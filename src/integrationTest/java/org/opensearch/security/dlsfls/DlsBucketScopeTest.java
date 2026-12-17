/*
 * Copyright OpenSearch Contributors
 * SPDX-License-Identifier: Apache-2.0
 */
package org.opensearch.security.dlsfls;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.apache.lucene.search.IndexSearcher;
import org.junit.Test;

import org.opensearch.index.IndexModule;
import org.opensearch.index.shard.SearchOperationListener;
import org.opensearch.plugins.Plugin;
import org.opensearch.search.aggregations.AggregationBuilder;
import org.opensearch.search.aggregations.AggregatorFactories;
import org.opensearch.search.aggregations.bucket.terms.InternalTerms;
import org.opensearch.search.aggregations.bucket.terms.LiveDocsBucketScope;
import org.opensearch.search.aggregations.bucket.terms.MultiTermsAggregationBuilder;
import org.opensearch.search.aggregations.bucket.terms.TermsAggregationBuilder;
import org.opensearch.search.aggregations.support.MultiTermsValuesSourceConfig;
import org.opensearch.search.internal.SearchContext;
import org.opensearch.security.support.ConfigConstants;
import org.opensearch.security.support.SecuritySettings;
import org.opensearch.test.framework.TestSecurityConfig.Role;
import org.opensearch.test.framework.TestSecurityConfig.User;
import org.opensearch.test.framework.cluster.ClusterManager;
import org.opensearch.test.framework.cluster.LocalCluster;
import org.opensearch.test.framework.cluster.TestRestClient;

import static org.opensearch.test.framework.TestSecurityConfig.AuthcDomain.AUTHC_HTTPBASIC_INTERNAL;
import static org.opensearch.test.framework.TestSecurityConfig.Role.ALL_ACCESS;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

public class DlsBucketScopeTest {
    private static final User ADMIN = new User("admin").roles(ALL_ACCESS);
    private static final User ALICE = user("alice", "a");
    private static final User BOB = user("bob", "b");
    private static final User NONE = user("none", "none");

    private static User user(String name, String tenant) {
        return new User(name).roles(new Role(name).clusterPermissions("cluster_composite_ops_ro").indexPermissions("read").dls("""
            {"term":{"tenant":"%s"}}
            """.formatted(tenant)).on("docs"));
    }

    // REST validation remains enabled. Run fixed collectors only in this test JVM,
    // against the searcher's existing reader and parsed query. No probe data goes into the response.
    public static class BucketProbe extends Plugin implements SearchOperationListener {
        private record Observation(boolean scoped, int segments, int readerDocs, Map<String, Map<String, Long>> counts) {
        }

        private static volatile Observation observed;
        private static volatile Exception failure;

        @Override
        public void onIndexModule(IndexModule module) {
            if ("docs".equals(module.getIndex().getName())) module.addSearchOperationListener(this);
        }

        private static MultiTermsAggregationBuilder pair(String field) {
            return new MultiTermsAggregationBuilder(field + "Pair").terms(
                List.of(
                    new MultiTermsValuesSourceConfig.Builder().setFieldName("tags").build(),
                    new MultiTermsValuesSourceConfig.Builder().setFieldName(field).build()
                )
            ).minDocCount(0).size(20);
        }

        @Override
        public void onQueryPhase(SearchContext context, long tookInNanos) {
            try {
                var reader = context.searcher().getDirectoryReader();
                var searcher = new IndexSearcher(reader);
                searcher.setQueryCache(null);
                var factories = new AggregatorFactories.Builder();
                for (AggregationBuilder builder : List.of(
                    new TermsAggregationBuilder("tags").field("tags").minDocCount(0),
                    new TermsAggregationBuilder("numbers").field("amount").minDocCount(0),
                    pair("tenant"),
                    pair("amount")
                ))
                    factories.addAggregator(builder);
                Map<String, Map<String, Long>> counts = new HashMap<>();
                var built = factories.build(context.getQueryShardContext(), null);
                for (var collector : built.createTopLevelAggregators(context)) {
                    // AggregatorBase registers each collector with the search context for cleanup.
                    collector.preCollection();
                    searcher.search(context.query(), collector);
                    collector.postCollection();
                    var result = (InternalTerms<?, ?>) collector.buildTopLevel();
                    Map<String, Long> buckets = new HashMap<>();
                    result.getBuckets().forEach(b -> buckets.put(b.getKeyAsString(), b.getDocCount()));
                    counts.put(result.getName(), buckets);
                }
                observed = new Observation(LiveDocsBucketScope.applies(reader), reader.leaves().size(), reader.numDocs(), counts);
            } catch (Exception e) {
                failure = e;
            }
        }
    }

    private static LocalCluster start(boolean enabled) {
        assertTrue(org.apache.lucene.index.Terms.class.desiredAssertionStatus());
        var cluster = new LocalCluster.Builder().clusterManager(ClusterManager.SINGLENODE)
            .plugin(BucketProbe.class)
            .anonymousAuth(false)
            .authc(AUTHC_HTTPBASIC_INTERNAL)
            .users(ADMIN, ALICE, BOB, NONE)
            .nodeSettings(Map.of(ConfigConstants.SECURITY_DLS_MODE, "lucene_level", SecuritySettings.DLS_LIVE_BUCKETS.getKey(), enabled))
            .build();
        cluster.before();
        return cluster;
    }

    private static void seed(TestRestClient admin) {
        for (String index : List.of("docs", "refa", "refb")) {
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

    private static Map<String, Map<String, Long>> reference(TestRestClient admin, String index, String tag) {
        var response = admin.postJson(index + "/_search?allow_partial_search_results=false&request_cache=false", """
            {"size":0,"query":{"term":{"tags":"%s"}},"aggs":{
              "tags":{"terms":{"field":"tags","min_doc_count":0}},
              "numbers":{"terms":{"field":"amount","min_doc_count":0}},
              "tenantPair":{"multi_terms":{"terms":[{"field":"tags"},{"field":"tenant"}],"min_doc_count":0,"size":20}},
              "amountPair":{"multi_terms":{"terms":[{"field":"tags"},{"field":"amount"}],"min_doc_count":0,"size":20}}
            }}
            """.formatted(tag));
        assertEquals(response.getBody(), 200, response.getStatusCode());
        var aggs = response.bodyAsJsonNode().get("aggregations");
        Map<String, Map<String, Long>> counts = new HashMap<>();
        for (String name : List.of("tags", "numbers", "tenantPair", "amountPair")) {
            Map<String, Long> buckets = new HashMap<>();
            for (var bucket : aggs.get(name).get("buckets")) {
                String key = bucket.has("key_as_string") ? bucket.get("key_as_string").asString() : bucket.get("key").asString();
                buckets.put(key, bucket.get("doc_count").asLong());
            }
            assertTrue(name, !buckets.isEmpty());
            counts.put(name, buckets);
        }
        return counts;
    }

    private static BucketProbe.Observation observe(TestRestClient client, String tag) {
        BucketProbe.observed = null;
        BucketProbe.failure = null;
        var response = client.postJson("docs/_search?allow_partial_search_results=false&request_cache=false", """
            {"size":0,"query":{"term":{"tags":"%s"}}}
            """.formatted(tag));
        assertEquals(response.getBody(), 200, response.getStatusCode());
        if (BucketProbe.failure != null) throw new AssertionError(BucketProbe.failure);
        assertNotNull(response.getBody(), BucketProbe.observed);
        return BucketProbe.observed;
    }

    @Test
    public void liveBuckets() {
        try (
            LocalCluster cluster = start(true);
            TestRestClient admin = cluster.getRestClient(ADMIN);
            TestRestClient alice = cluster.getRestClient(ALICE);
            TestRestClient bob = cluster.getRestClient(BOB);
            TestRestClient none = cluster.getRestClient(NONE)
        ) {
            seed(admin);
            checkValidation(alice);
            var all = observe(admin, "green");
            var a = reference(admin, "refa", "green");
            var b = reference(admin, "refb", "green");
            assertEquals(Map.of("red", 0L, "blue", 1L, "green", 1L), a.get("tags"));
            assertEquals(Map.of("amber", 0L, "brown", 0L, "green", 1L, "yellow", 1L), b.get("tags"));
            assertEquals(false, all.scoped());
            for (int segments : List.of(2, 1)) {
                if (segments == 1) {
                    assertEquals(200, admin.post("docs/_forcemerge?max_num_segments=1").getStatusCode());
                    assertEquals(200, admin.post("docs/_refresh").getStatusCode());
                }
                // The reader retains all four physical documents. Only bucket discovery
                // requests the separate per-leaf DLS population.
                var aliceView = new BucketProbe.Observation(true, segments, 4, a);
                assertEquals(aliceView, observe(alice, "green"));
                assertEquals(new BucketProbe.Observation(true, segments, 4, b), observe(bob, "green"));
                // Bob has visible documents, but none match red. All his keys should still appear with zero counts.
                assertEquals(reference(admin, "refb", "red"), observe(bob, "red").counts());
                var empty = observe(none, "green");
                assertEquals(4, empty.readerDocs());
                assertEquals(4, empty.counts().size());
                assertTrue(empty.counts().values().stream().allMatch(Map::isEmpty));
                assertEquals(aliceView, observe(alice, "green"));
                assertEquals(all.counts(), observe(admin, "green").counts());
            }
        }
    }

    private static void checkValidation(TestRestClient client) {
        for (String aggregation : List.of("""
            {"terms":{"field":"tags","min_doc_count":0}}
            """, """
            {"terms":{"field":"amount","min_doc_count":0}}
            """, """
            {"multi_terms":{"terms":[{"field":"tags"},{"field":"amount"}],"min_doc_count":0}}
            """, """
            {"global":{}}
            """)) {
            var response = client.postJson("docs/_search", """
                {"size":0,"aggs":{"restricted":%s}}
                """.formatted(aggregation));
            assertTrue(response.getBody(), response.getStatusCode() >= 400);
            String expected = aggregation.contains("global") ? "global aggregations are not supported" : "min_doc_count 0 is not supported";
            assertTrue(response.getBody(), response.getBody().contains(expected));
        }
    }

}
