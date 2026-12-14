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
import org.opensearch.tasks.Task;
import org.opensearch.transport.client.Client;
import org.opensearch.transport.client.FilterClient;
import org.opensearch.transport.client.ParentTaskAssigningClient;

/** Resolves role-defined terms lookups before the policy is combined with the caller's query. */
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
                // Capture the caller's context before adding the grant. A callback can dispatch another policy fetch or the final search.
                ActionListener<Response> callerContextListener = new ContextPreservingActionListener<>(
                    threadContext.newRestorableContext(true),
                    lookupListener
                );
                try (StoredContext ignored = threadContext.newStoredContext(true)) {
                    if (lookupDocuments.isAllowed(lookupRequest)) {
                        lookupDocuments.applyTo(threadContext);
                    }
                    super.doExecute(action, lookupRequest, callerContextListener);
                }
            }
        };
    }
}
