/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.configuration;

import java.util.Objects;
import java.util.concurrent.TimeUnit;

import org.junit.Test;

import org.opensearch.action.ActionRequest;
import org.opensearch.action.ActionType;
import org.opensearch.action.get.GetRequest;
import org.opensearch.action.support.PlainActionFuture;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.action.ActionResponse;
import org.opensearch.security.privileges.dlsfls.DlsFlsLegacyHeaders;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.test.client.NoOpClient;
import org.opensearch.threadpool.ThreadPool;

import static org.junit.Assert.assertEquals;

public class DlsSearchRewriteClientTest {
    @Test
    public void testOrdinaryDispatchReevaluatesDlsAndRestoresCaller() {
        assertDispatchScope(ConfigConstants.OPENDISTRO_SECURITY_FILTER_LEVEL_DLS_DONE, false);
    }

    @Test
    public void testHybridDispatchReevaluatesDlsAndRestoresCaller() {
        assertDispatchScope(ConfigConstants.OPENDISTRO_SECURITY_DLS_QUERY_FILTER_APPLIED, false);
    }

    @Test
    public void testExistingDocumentGrantStaysOnLegacyPath() {
        assertDispatchScope(ConfigConstants.OPENDISTRO_SECURITY_FILTER_LEVEL_DLS_DONE, true);
    }

    private void assertDispatchScope(String completionHeader, boolean hasGrant) {
        var threadPool = new ThreadPool(Settings.builder().put("node.name", "rewrite-context-test").build());
        try (var delegate = new NoOpClient(threadPool) {
            @Override
            protected <Request extends ActionRequest, Response extends ActionResponse> void doExecute(
                ActionType<Response> action,
                Request request,
                ActionListener<Response> listener
            ) {
                ThreadContext context = threadPool().getThreadContext();
                threadPool().generic().execute(() -> {
                    boolean correctScope = "caller".equals(context.getTransient("test-caller"))
                        && Objects.equals(hasGrant ? "true" : null, context.getHeader(completionHeader))
                        && Objects.equals(
                            hasGrant ? "filter" : null,
                            context.getHeader(ConfigConstants.OPENDISTRO_SECURITY_DLS_MODE_HEADER)
                        )
                        && Objects.equals(hasGrant ? "parent" : null, context.getTransient(DlsFlsLegacyHeaders.TRANSIENT_HEADER));
                    listener.onFailure(new IllegalArgumentException(correctScope ? "lookup failed" : "incorrect child context"));
                });
            }
        }) {
            ThreadContext context = delegate.threadPool().getThreadContext();
            context.putTransient("test-caller", "caller");
            context.putTransient(DlsFlsLegacyHeaders.TRANSIENT_HEADER, "parent");
            context.putHeader(completionHeader, "true");
            context.putHeader(ConfigConstants.OPENDISTRO_SECURITY_DLS_MODE_HEADER, "filter");
            if (hasGrant) {
                context.putHeader(ConfigConstants.OPENDISTRO_SECURITY_DOC_ALLOWLIST_HEADER, "grant");
            }
            PlainActionFuture<String> parentScope = new PlainActionFuture<>();
            new DlsSearchRewriteClient(delegate).get(new GetRequest("test-lookup", "1"), ActionListener.wrap(unused -> {
                parentScope.onFailure(new IllegalStateException("expected lookup failure"));
            }, failure -> {
                if ("true".equals(context.getHeader(completionHeader)) && "caller".equals(context.getTransient("test-caller"))) {
                    parentScope.onResponse(failure.getMessage());
                } else {
                    parentScope.onFailure(new IllegalStateException("incorrect parent context", failure));
                }
            }));
            assertEquals("lookup failed", parentScope.actionGet(10, TimeUnit.SECONDS));
            assertEquals("true", context.getHeader(completionHeader));
        }
    }
}
