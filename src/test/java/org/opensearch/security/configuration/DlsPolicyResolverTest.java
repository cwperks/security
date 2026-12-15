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

import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

import org.apache.lucene.search.TotalHits;
import org.junit.Test;

import org.opensearch.action.admin.indices.settings.get.GetSettingsAction;
import org.opensearch.action.admin.indices.settings.get.GetSettingsRequest;
import org.opensearch.action.admin.indices.settings.get.GetSettingsResponse;
import org.opensearch.action.get.GetAction;
import org.opensearch.action.get.GetRequest;
import org.opensearch.action.get.GetResponse;
import org.opensearch.action.search.SearchAction;
import org.opensearch.action.search.SearchRequest;
import org.opensearch.action.search.SearchResponse;
import org.opensearch.cluster.node.DiscoveryNode;
import org.opensearch.cluster.service.ClusterService;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.common.bytes.BytesArray;
import org.opensearch.core.common.io.stream.NamedWriteableRegistry;
import org.opensearch.core.tasks.TaskId;
import org.opensearch.core.xcontent.NamedXContentRegistry;
import org.opensearch.index.query.BaseQueryRewriteContext;
import org.opensearch.index.query.BoolQueryBuilder;
import org.opensearch.index.query.QueryBuilders;
import org.opensearch.indices.IndicesService;
import org.opensearch.indices.TermsLookup;
import org.opensearch.search.SearchHit;
import org.opensearch.search.SearchHits;
import org.opensearch.security.privileges.DocumentAllowList;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.tasks.Task;
import org.opensearch.transport.client.Client;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.sameInstance;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

public class DlsPolicyResolverTest {
    @Test
    public void restoresCallerContextWhenLookupFails() {
        ThreadContext context = new ThreadContext(Settings.EMPTY);
        context.putHeader("caller", "original");
        Client client = mock(Client.class);
        IndicesService indices = mock(IndicesService.class);
        stubRewriteContext(client, indices);
        ClusterService cluster = mock(ClusterService.class);
        DiscoveryNode node = mock(DiscoveryNode.class);
        when(cluster.localNode()).thenReturn(node);
        when(node.getId()).thenReturn("node");
        Task task = mock(Task.class);
        when(task.getId()).thenReturn(42L);
        AtomicReference<ActionListener<GetResponse>> pending = new AtomicReference<>();
        doAnswer(call -> {
            GetRequest request = call.getArgument(1);
            assertThat(request.getParentTask(), is(new TaskId("node", 42L)));
            assertPolicyLookupContext(context, "alice");
            pending.set(call.getArgument(2));
            return null;
        }).when(client).execute(eq(GetAction.INSTANCE), any(GetRequest.class), any());

        DocumentAllowList grants = new DocumentAllowList();
        grants.add("lookup", "alice");
        BoolQueryBuilder policy = QueryBuilders.boolQuery()
            .should(QueryBuilders.termsLookupQuery("tenant", TermsLookup.byId("lookup", "alice", "tenants")));
        AtomicReference<Exception> failure = new AtomicReference<>();
        DlsPolicyResolver resolver = new DlsPolicyResolver(client, cluster, indices, context, task);
        resolver.resolve(
            policy,
            grants,
            0L,
            ActionListener.wrap(result -> { throw new AssertionError("Expected lookup failure"); }, error -> {
                assertThat(context.getHeader("caller"), is("original"));
                assertThat(context.getHeader(ConfigConstants.OPENDISTRO_SECURITY_FILTER_LEVEL_DLS_DONE), is((String) null));
                assertThat(DocumentAllowList.get(context).isEmpty(), is(true));
                failure.set(error);
            })
        );

        assertThat(DocumentAllowList.get(context).isEmpty(), is(true));
        RuntimeException error = new RuntimeException("lookup failed");
        try (ThreadContext.StoredContext ignored = context.stashContext()) {
            context.putHeader("worker", "unrelated");
            pending.get().onFailure(error);
            assertThat(failure.get(), sameInstance(error));
            assertThat(context.getHeader("worker"), is("unrelated"));
        }
    }

    private static void stubRewriteContext(Client client, IndicesService indices) {
        when(client.settings()).thenReturn(Settings.EMPTY);
        when(indices.getRewriteContext(any())).thenReturn(
            new BaseQueryRewriteContext(NamedXContentRegistry.EMPTY, new NamedWriteableRegistry(List.of()), client, () -> 0L)
        );
    }

    static void stubPolicyLookup(
        IndicesService indices,
        Client client,
        ThreadContext threadContext,
        boolean queryLookup,
        AtomicReference<Runnable> completeFirstLookup
    ) {
        stubRewriteContext(client, indices);
        if (queryLookup) {
            GetSettingsResponse settings = mock(GetSettingsResponse.class);
            when(settings.getIndexToSettings()).thenReturn(Map.of("lookup", Settings.EMPTY));
            SearchHit hit = new SearchHit(0).sourceRef(new BytesArray("{\"tenants\":[\"allowed\"]}"));
            SearchHits hits = new SearchHits(new SearchHit[] { hit }, new TotalHits(1, TotalHits.Relation.EQUAL_TO), 1);
            SearchResponse lookup = mock(SearchResponse.class);
            when(lookup.getHits()).thenReturn(hits);
            doAnswer(call -> {
                assertPolicyLookupContext(threadContext, DocumentAllowList.ANY_DOCUMENT_ID);
                ActionListener<GetSettingsResponse> listener = call.getArgument(2);
                completeFirstLookup.set(() -> listener.onResponse(settings));
                return null;
            }).when(client).execute(eq(GetSettingsAction.INSTANCE), any(GetSettingsRequest.class), any());
            doAnswer(call -> {
                assertPolicyLookupContext(threadContext, DocumentAllowList.ANY_DOCUMENT_ID);
                call.<ActionListener<SearchResponse>>getArgument(2).onResponse(lookup);
                return null;
            }).when(client).execute(eq(SearchAction.INSTANCE), any(SearchRequest.class), any());
        } else {
            GetResponse lookup = mock(GetResponse.class);
            when(lookup.getSourceAsMap()).thenReturn(Map.of("tenants", List.of("allowed")));
            doAnswer(call -> {
                assertPolicyLookupContext(threadContext, "alice");
                ActionListener<GetResponse> listener = call.getArgument(2);
                completeFirstLookup.set(() -> listener.onResponse(lookup));
                return null;
            }).when(client).execute(eq(GetAction.INSTANCE), any(GetRequest.class), any());
        }
    }

    private static void assertPolicyLookupContext(ThreadContext threadContext, String lookupId) {
        assertThat(threadContext.getHeader("caller"), is("original"));
        String expectedMarker = DocumentAllowList.ANY_DOCUMENT_ID.equals(lookupId) ? null : "true";
        assertThat(threadContext.getHeader(ConfigConstants.OPENDISTRO_SECURITY_FILTER_LEVEL_DLS_DONE), is(expectedMarker));
        DocumentAllowList allowlist = DocumentAllowList.get(threadContext);
        assertThat(allowlist.isAllowed("lookup", lookupId), is(true));
        assertThat(allowlist.isAllowed("unrelated", lookupId), is(false));
    }
}
