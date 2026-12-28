/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 *
 * Modifications Copyright OpenSearch Contributors. See
 * GitHub history for details.
 */

package org.opensearch.security.configuration;

import org.opensearch.action.ActionRequest;
import org.opensearch.action.ActionType;
import org.opensearch.action.get.GetRequest;
import org.opensearch.action.support.ContextPreservingActionListener;
import org.opensearch.cluster.service.ClusterService;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.common.util.concurrent.ThreadContext.StoredContext;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.action.ActionResponse;
import org.opensearch.index.query.BaseQueryRewriteContext;
import org.opensearch.index.query.BoolQueryBuilder;
import org.opensearch.index.query.QueryBuilders;
import org.opensearch.index.query.QueryRewriteContext;
import org.opensearch.index.query.Rewriteable;
import org.opensearch.indices.IndicesService;
import org.opensearch.security.privileges.DocumentAllowList;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.tasks.Task;
import org.opensearch.transport.client.Client;
import org.opensearch.transport.client.FilterClient;
import org.opensearch.transport.client.ParentTaskAssigningClient;

/**
 * Resolves terms lookups in a role's DLS query. For example, a role can restrict a search to the
 * departments listed in a directory document even when the caller cannot read that document.
 * OpenSearch fetches the department names during query rewriting and substitutes them into the
 * terms query. The handler can then apply the restriction using just those names.
 * <p>
 * Only the role query is rewritten here. A lookup in the caller's own query must run with the
 * caller's permissions, even if it references the same directory index.
 */
final class DlsPolicyResolver {
    private final Client client;
    private final IndicesService indicesService;
    private final ThreadContext threadContext;

    DlsPolicyResolver(
        Client nodeClient,
        ClusterService clusterService,
        IndicesService indicesService,
        ThreadContext threadContext,
        Task task
    ) {
        this.client = task == null ? nodeClient : new ParentTaskAssigningClient(nodeClient, clusterService.localNode(), task);
        this.indicesService = indicesService;
        this.threadContext = threadContext;
    }

    void resolve(BoolQueryBuilder policy, DocumentAllowList lookupDocuments, long now, ActionListener<BoolQueryBuilder> listener) {
        // Use the same registries and fixed request time as the search, but route the reads issued
        // by Core during this rewrite through a client scoped to the policy's lookup targets.
        QueryRewriteContext baseContext = indicesService.getRewriteContext(() -> now);
        QueryRewriteContext policyContext = new BaseQueryRewriteContext(
            baseContext.getXContentRegistry(),
            baseContext.getWriteableRegistry(),
            createPolicyLookupClient(lookupDocuments),
            () -> now
        );

        Rewriteable.rewriteAndFetch(policy, policyContext, ActionListener.wrap(query -> {
            // Rewriting can replace the outer bool query, for example with match_none.
            listener.onResponse(query instanceof BoolQueryBuilder bool ? bool : QueryBuilders.boolQuery().must(query));
        }, listener::onFailure));
    }

    private Client createPolicyLookupClient(DocumentAllowList lookupDocuments) {
        return new FilterClient(client) {
            @Override
            protected <Request extends ActionRequest, Response extends ActionResponse> void doExecute(
                ActionType<Response> action,
                Request lookupRequest,
                ActionListener<Response> lookupListener
            ) {
                // Closing the stored context below restores the dispatching thread. The listener can
                // run before that happens or later on another thread. Capture the caller's context
                // before adding the allowlist so both success and failure callbacks run without this
                // grant. A success callback may immediately start the next lookup or the final search.
                ActionListener<Response> callerContextListener = new ContextPreservingActionListener<>(
                    threadContext.newRestorableContext(true),
                    lookupListener
                );
                try (StoredContext ignored = threadContext.newStoredContext(true)) {
                    if (lookupDocuments.isAllowed(lookupRequest)) {
                        lookupDocuments.applyTo(threadContext);
                        // The exact ID already constrains this policy GET. Reapplying caller DLS would
                        // turn it into an unauthorized search or hide the lookup document at the reader.
                        if (lookupRequest instanceof GetRequest && DocumentAllowList.isAllowed(lookupRequest, threadContext)) {
                            threadContext.putHeader(ConfigConstants.OPENDISTRO_SECURITY_FILTER_LEVEL_DLS_DONE, "true");
                        }
                    }
                    super.doExecute(action, lookupRequest, callerContextListener);
                }
            }
        };
    }
}
