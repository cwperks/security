/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.configuration;

import java.util.List;

import org.opensearch.action.ActionRequest;
import org.opensearch.action.ActionType;
import org.opensearch.action.support.ContextPreservingActionListener;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.action.ActionResponse;
import org.opensearch.security.privileges.dlsfls.DlsFlsLegacyHeaders;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.transport.client.Client;
import org.opensearch.transport.client.FilterClient;

/**
 * Starts independent rewrite dispatches without the enclosing search's DLS completion state.
 */
public final class DlsSearchRewriteClient extends FilterClient {
    private static final List<String> PARENT_HEADERS = List.of(
        ConfigConstants.OPENDISTRO_SECURITY_FILTER_LEVEL_DLS_DONE,
        ConfigConstants.OPENDISTRO_SECURITY_DLS_QUERY_FILTER_APPLIED,
        ConfigConstants.OPENDISTRO_SECURITY_DLS_MODE_HEADER
    );

    public DlsSearchRewriteClient(Client client) {
        super(client);
    }

    @Override
    protected <Request extends ActionRequest, Response extends ActionResponse> void doExecute(
        ActionType<Response> action,
        Request request,
        ActionListener<Response> listener
    ) {
        ThreadContext context = threadPool().getThreadContext();
        // Role lookups still share the outer grant until they are resolved separately.
        if (context.getHeader(ConfigConstants.OPENDISTRO_SECURITY_DOC_ALLOWLIST_HEADER) != null
            || (context.getHeader(ConfigConstants.OPENDISTRO_SECURITY_FILTER_LEVEL_DLS_DONE) == null
                && context.getHeader(ConfigConstants.OPENDISTRO_SECURITY_DLS_QUERY_FILTER_APPLIED) == null)) {
            super.doExecute(action, request, listener);
            return;
        }

        var parentListener = ContextPreservingActionListener.wrapPreservingContext(listener, context);
        try (var ignored = context.newStoredContext(true, false, List.of(DlsFlsLegacyHeaders.TRANSIENT_HEADER), PARENT_HEADERS)) {
            super.doExecute(action, request, parentListener);
        }
    }
}
