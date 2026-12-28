/*
 * Copyright OpenSearch Contributors
 * SPDX-License-Identifier: Apache-2.0
 */
package org.opensearch.security.dlsfls;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.Test;

import org.opensearch.index.IndexModule;
import org.opensearch.index.shard.SearchOperationListener;
import org.opensearch.plugins.Plugin;
import org.opensearch.search.internal.SearchContext;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.security.support.SecuritySettings;
import org.opensearch.test.framework.TestSecurityConfig.Role;
import org.opensearch.test.framework.TestSecurityConfig.User;
import org.opensearch.test.framework.cluster.ClusterManager;
import org.opensearch.test.framework.cluster.LocalCluster;
import org.opensearch.test.framework.cluster.TestRestClient;

import tools.jackson.databind.JsonNode;

import static org.opensearch.test.framework.TestSecurityConfig.AuthcDomain.AUTHC_HTTPBASIC_INTERNAL;
import static org.opensearch.test.framework.TestSecurityConfig.Role.ALL_ACCESS;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertTrue;

public class DlsAggregationProjectionTest {
    private static final User ADMIN = new User("admin").roles(ALL_ACCESS);
    private static final User ALICE = user("alice", "a");
    private static final User BOB = user("bob", "b");
    private static final User NONE = user("none", "none");

    private static User user(String name, String tenant) {
        return new User(name).roles(new Role(name).clusterPermissions("cluster_composite_ops_ro").indexPermissions("read").dls("""
            {"term":{"tenant":"%s"}}
            """.formatted(tenant)).on("docs"));
    }

    // Normal terms buckets already respect live documents. Inspect the dictionary too so
    // the test fails if the entire projection is accidentally skipped.
    public static class DictionaryProbe extends Plugin implements SearchOperationListener {
        private static volatile Set<String> tags;

        @Override
        public void onIndexModule(IndexModule module) {
            if ("docs".equals(module.getIndex().getName())) module.addSearchOperationListener(this);
        }

        @Override
        public void onQueryPhase(SearchContext context, long tookInNanos) {
            var leaves = context.searcher().getIndexReader().leaves();
            if (leaves.size() < 2) return;
            Set<String> result = new HashSet<>();
            try {
                for (var leaf : leaves) {
                    var values = leaf.reader().getSortedSetDocValues("tags");
                    for (long i = 0; i < values.getValueCount(); i++) {
                        result.add(values.lookupOrd(i).utf8ToString());
                    }
                }
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
            tags = result;
        }
    }

    private static LocalCluster start(boolean enabled) {
        assertTrue(org.apache.lucene.index.Terms.class.desiredAssertionStatus());
        var cluster = new LocalCluster.Builder().clusterManager(ClusterManager.SINGLENODE)
            .plugin(DictionaryProbe.class)
            .anonymousAuth(false)
            .authc(AUTHC_HTTPBASIC_INTERNAL)
            .users(ADMIN, ALICE, BOB, NONE)
            .nodeSettings(Map.of(ConfigConstants.SECURITY_DLS_MODE, "lucene_level", SecuritySettings.DLS_DOC_VALUES.getKey(), enabled))
            .build();
        cluster.before();
        return cluster;
    }

    private static void seed(TestRestClient admin) {
        for (String index : List.of("docs", "refa", "refb", "empty")) {
            var response = admin.putJson(index, """
                {"settings":{"number_of_shards":1,"number_of_replicas":0,"refresh_interval":"-1"},
                 "mappings":{"properties":{"tenant":{"type":"keyword"},"tags":{"type":"keyword"},"amount":{"type":"long"}}}}
                """);
            assertEquals(response.getBody(), 200, response.getStatusCode());
        }
        add(admin, "a1", "blue", "red", 10);
        add(admin, "b1", "amber", "brown", 20);
        assertEquals(200, admin.post("_refresh").getStatusCode());
        add(admin, "a2", "blue", "green", 30);
        add(admin, "b2", "green", "yellow", 40);
        assertEquals(200, admin.post("_refresh").getStatusCode());
    }

    private static void add(TestRestClient admin, String id, String tag, String other, int amount) {
        String tenant = id.substring(0, 1);
        for (String index : List.of("docs", "ref" + tenant)) {
            var response = admin.putJson(index + "/_doc/" + id, """
                {"tenant":"%s","tags":["%s","%s"],"amount":[%d,%d]}
                """.formatted(tenant, tag, other, amount, amount + 1));
            assertEquals(response.getBody(), 201, response.getStatusCode());
        }
    }

    private static JsonNode aggregate(TestRestClient client, String index, boolean cache) {
        var response = client.postJson(index + "/_search?allow_partial_search_results=false&request_cache=" + cache, """
            {"size":0,"aggs":{
              "tags":{"terms":{"field":"tags","execution_hint":"global_ordinals"},"aggs":{"amount":{"sum":{"field":"amount"}}}},
              "mapped":{"terms":{"field":"tags","execution_hint":"map"}},
              "distinct":{"cardinality":{"field":"tags"}},
              "amount":{"stats":{"field":"amount"}}
            }}
            """);
        assertEquals(response.getBody(), 200, response.getStatusCode());
        return response.bodyAsJsonNode().get("aggregations");
    }

    @Test
    public void projected() {
        compare(true);
    }

    @Test
    public void baseline() {
        compare(false);
    }

    private void compare(boolean enabled) {
        try (
            LocalCluster cluster = start(enabled);
            TestRestClient admin = cluster.getRestClient(ADMIN);
            TestRestClient alice = cluster.getRestClient(ALICE);
            TestRestClient bob = cluster.getRestClient(BOB);
            TestRestClient none = cluster.getRestClient(NONE)
        ) {
            seed(admin);
            var all = aggregate(admin, "docs", false);
            var a = aggregate(admin, "refa", false);
            var b = aggregate(admin, "refb", false);
            var empty = aggregate(admin, "empty", false);
            assertNotEquals(a, b);
            var physical = Set.of("amber", "blue", "brown", "green", "red", "yellow");
            DictionaryProbe.tags = null;
            assertEquals(a, aggregate(alice, "docs", false));
            assertEquals(enabled ? Set.of("blue", "green", "red") : physical, DictionaryProbe.tags);
            DictionaryProbe.tags = null;
            assertEquals(b, aggregate(bob, "docs", false));
            assertEquals(enabled ? Set.of("amber", "brown", "green", "yellow") : physical, DictionaryProbe.tags);
            for (boolean cache : List.of(false, true, true)) {
                assertEquals(a, aggregate(alice, "docs", cache));
                assertEquals(b, aggregate(bob, "docs", cache));
                assertEquals(empty, aggregate(none, "docs", cache));
                assertEquals(a, aggregate(alice, "docs", cache));
                assertEquals(all, aggregate(admin, "docs", cache));
            }
        }
    }
}
