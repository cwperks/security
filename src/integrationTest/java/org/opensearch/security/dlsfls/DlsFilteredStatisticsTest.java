/*
 * Copyright OpenSearch Contributors
 * SPDX-License-Identifier: Apache-2.0
 */
package org.opensearch.security.dlsfls;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.junit.Test;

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
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertTrue;

public class DlsFilteredStatisticsTest {
    private static final String A = """
        {"term":{"tenant":"a"}}
        """;
    private static final String MATCH = """
        {"query":{"term":{"body":"blue"}}}
        """;
    private static final User ADMIN = new User("admin").roles(ALL_ACCESS);
    private static final User ALICE = restricted("alice", A);
    private static final String B = """
        {"term":{"tenant":"b"}}
        """;
    private static final User BOB = restricted("bob", B);
    private static final User MULTI = new User("multi").roles(
        new Role("multi_a").clusterPermissions("cluster_composite_ops_ro").indexPermissions("read").dls(A).on("docs"),
        new Role("multi_b").indexPermissions("read").dls(B).on("refb")
    );
    private static final User LOOKUP = restricted("lookupuser", """
        {"terms":{"tenant":{"index":"directory","id":"1","path":"tenants"}}}
        """);
    private static final User FLS = new User("fields").roles(
        new Role("fields").clusterPermissions("cluster_composite_ops_ro").indexPermissions("read").dls(A).fls("!secret").on("docs")
    );
    private static final List<String> TYPES = List.of("query_then_fetch", "dfs_query_then_fetch");

    private static User restricted(String name, String policy) {
        return new User(name).roles(
            new Role(name).clusterPermissions("cluster_composite_ops_ro").indexPermissions("read").dls(policy).on("docs", "view")
        );
    }

    private static LocalCluster start(String mode, boolean enabled) {
        Map<String, Object> settings = new LinkedHashMap<>();
        settings.put(ConfigConstants.SECURITY_DLS_MODE, mode);
        if (enabled) settings.put(SecuritySettings.DLS_FILTERED_STATISTICS.getKey(), true);
        LocalCluster cluster = new LocalCluster.Builder().clusterManager(ClusterManager.SINGLENODE)
            .anonymousAuth(false)
            .authc(AUTHC_HTTPBASIC_INTERNAL)
            .users(ADMIN, ALICE, BOB, LOOKUP, FLS, MULTI)
            .nodeSettings(settings)
            .build();
        cluster.before();
        return cluster;
    }

    private static void seed(TestRestClient admin, int shards) {
        for (String index : List.of("docs", "refa", "refb")) {
            var created = admin.putJson(index, """
                {"settings":{"number_of_shards":%1$d,"number_of_routing_shards":%1$d,"number_of_replicas":0},
                 "mappings":{"properties":{"tenant":{"type":"keyword"},"body":{"type":"text"},
                 "public":{"type":"boolean"},"parts":{"type":"nested","properties":{"body":{"type":"text"}}}}}}
                """.formatted(shards));
            assertEquals(created.toString(), 200, created.getStatusCode());
        }
        add(admin, "1", "a", "blue blue", true);
        add(admin, "2", "a", "blue red yellow green", false);
        add(admin, "3", "a", "red", true);
        add(admin, "4", "b", "blue", true);
        add(admin, "5", "b", "red green yellow orange", true);
        add(admin, "6", "b", "green", true);
        add(admin, "7", "b", "red", false);
        assertEquals(201, admin.putJson("directory/_doc/1?refresh=true", """
            {"tenants":["a"]}
            """).getStatusCode());
        assertEquals(200, admin.post("_refresh").getStatusCode());
    }

    private static void add(TestRestClient admin, String id, String tenant, String body, boolean visible) {
        String source = """
            {"body":"%s","tenant":"%s","secret":"hidden","public":%s,"parts":[{"body":"%s"}]}
            """.formatted(body, tenant, visible, body);
        // Route the two matching A documents to different shards, keeping the same layout in each reference.
        String routing = Integer.parseInt(id) % 2 == 1 ? "a" : "b";
        for (String index : List.of("docs", "ref" + tenant)) {
            assertEquals(201, admin.putJson(index + "/_doc/" + id + "?routing=" + routing, source).getStatusCode());
        }
    }

    private static Map<String, Double> scores(TestRestClient client, String index, String type, String query) {
        var response = client.postJson(
            index + "/_search?request_cache=false&allow_partial_search_results=false&search_type=" + type,
            query
        );
        JsonNode json = response.bodyAsJsonNode();
        assertEquals(json.toString(), 200, response.getStatusCode());
        assertEquals(json.toString(), 0, json.at("/_shards/failed").asInt());
        Map<String, Double> result = new LinkedHashMap<>();
        for (JsonNode hit : json.at("/hits/hits")) {
            assertTrue(hit.toString(), hit.path("_score").isNumber());
            result.put(hit.path("_id").asText(), hit.path("_score").asDouble());
        }
        assertEquals(json.toString(), json.at("/hits/total/value").asInt(), result.size());
        assertFalse(json.toString(), result.isEmpty());
        return result;
    }

    private static void same(Map<String, Double> expected, Map<String, Double> actual) {
        assertEquals(expected.keySet(), actual.keySet());
        expected.forEach((id, score) -> assertEquals("Expected " + expected + " but got " + actual, score, actual.get(id), 1e-5));
    }

    @Test
    public void concreteIndexAndHiddenWrites() {
        try (
            LocalCluster cluster = start("filter_level", true);
            TestRestClient admin = cluster.getRestClient(ADMIN);
            TestRestClient alice = cluster.getRestClient(ALICE);
            TestRestClient bob = cluster.getRestClient(BOB)
        ) {
            seed(admin, 1);
            Map<String, Double> expected = scores(admin, "refa", TYPES.get(0), MATCH);
            assertEquals(List.of("1", "2"), List.copyOf(expected.keySet()));
            assertTrue(expected.get("1") > expected.get("2"));
            for (String type : TYPES) {
                same(expected, scores(alice, "docs", type, MATCH));
                same(scores(admin, "refb", type, MATCH), scores(bob, "docs", type, MATCH));
            }
            var before = scores(admin, "docs", TYPES.get(0), MATCH);
            for (int i = 8; i <= 12; i++)
                add(admin, "" + i, "b", "blue blue blue", true);
            assertEquals(200, admin.post("_refresh").getStatusCode());
            for (String type : TYPES) {
                same(expected, scores(alice, "docs", type, MATCH));
                same(scores(admin, "refb", type, MATCH), scores(bob, "docs", type, MATCH));
                assertNotEquals(before.get("1"), scores(admin, "docs", type, MATCH).get("1"), 1e-5);
            }
        }
    }

    @Test
    public void disabledRetainsScoringPolicyClauses() {
        try (
            LocalCluster cluster = start("filter_level", false);
            TestRestClient admin = cluster.getRestClient(ADMIN);
            TestRestClient alice = cluster.getRestClient(ALICE)
        ) {
            seed(admin, 1);
            // The original handler adds the user query as MUST to the role's minimum-should-match bool.
            String legacy = """
                {"query":{"bool":{"must":{"term":{"body":"blue"}},"should":{"term":{"tenant":"a"}},"minimum_should_match":1}}}
                """;
            for (String type : TYPES) {
                var actual = scores(alice, "docs", type, MATCH);
                same(scores(admin, "docs", type, legacy), actual);
                assertEquals(scores(admin, "refa", type, MATCH).keySet(), actual.keySet());
                assertNotEquals(scores(admin, "refa", type, MATCH).get("1"), actual.get("1"), 1e-5);
            }
        }
    }

    @Test
    public void luceneLevelIsUnaffected() {
        var off = readerScores(false);
        var on = readerScores(true);
        for (String type : TYPES)
            same(off.get(type), on.get(type));
    }

    private static Map<String, Map<String, Double>> readerScores(boolean enabled) {
        try (
            LocalCluster cluster = start("lucene_level", enabled);
            TestRestClient admin = cluster.getRestClient(ADMIN);
            TestRestClient alice = cluster.getRestClient(ALICE)
        ) {
            seed(admin, 1);
            Map<String, Map<String, Double>> results = new LinkedHashMap<>();
            for (String type : TYPES) {
                var actual = scores(alice, "docs", type, MATCH);
                assertEquals(scores(admin, "refa", type, MATCH).keySet(), actual.keySet());
                results.put(type, actual);
            }
            return results;
        }
    }

    @Test
    public void twoShardsAndOrdinaryAlias() {
        try (
            LocalCluster cluster = start("filter_level", true);
            TestRestClient admin = cluster.getRestClient(ADMIN);
            TestRestClient alice = cluster.getRestClient(ALICE)
        ) {
            seed(admin, 2);
            assertNotEquals(
                scores(admin, "refa", "query_then_fetch", MATCH).get("1"),
                scores(admin, "refa", "dfs_query_then_fetch", MATCH).get("1"),
                1e-5
            );
            var aliases = admin.postJson("_aliases", """
                {"actions":[
                  {"add":{"index":"docs","alias":"view","filter":{"term":{"public":true}}}}
                ]}
                """);
            assertEquals(aliases.getBody(), 200, aliases.getStatusCode());
            for (String type : TYPES) {
                var reference = scores(admin, "refa", type, MATCH);
                same(reference, scores(alice, "docs", type, MATCH));
                // The default alias filters hits only. Its BM25 corpus is still the set admitted by DLS.
                same(Map.of("1", reference.get("1")), scores(alice, "view", type, MATCH));
            }
        }
    }

    @Test
    public void differentPoliciesOnTwoIndices() {
        try (
            LocalCluster cluster = start("filter_level", true);
            TestRestClient admin = cluster.getRestClient(ADMIN);
            TestRestClient multi = cluster.getRestClient(MULTI)
        ) {
            seed(admin, 1);
            Map<String, Map<String, Double>> reference = new LinkedHashMap<>();
            for (String type : TYPES) {
                reference.put(type, scores(admin, "refa,refb", type, MATCH));
            }
            // This user sees tenant A on docs, but only tenant B on the second index.
            assertEquals(201, admin.putJson("refb/_doc/8?refresh=true", """
                {"tenant":"a","body":"blue blue blue"}
                """).getStatusCode());
            for (String type : TYPES) {
                same(reference.get(type), scores(multi, "docs,refb", type, MATCH));
            }
        }
    }

    @Test
    public void lookupAndFieldRestrictions() {
        try (
            LocalCluster cluster = start("filter_level", true);
            TestRestClient admin = cluster.getRestClient(ADMIN);
            TestRestClient lookup = cluster.getRestClient(LOOKUP);
            TestRestClient fields = cluster.getRestClient(FLS)
        ) {
            seed(admin, 1);
            for (String type : TYPES) {
                var reference = scores(admin, "refa", type, MATCH);
                same(reference, scores(lookup, "docs", type, MATCH));
                same(reference, scores(fields, "docs", type, MATCH));
            }
            assertEquals(403, lookup.get("directory/_search").getStatusCode());
            JsonNode hit = fields.postJson("docs/_search", MATCH).bodyAsJsonNode().at("/hits/hits/0");
            assertTrue(hit.path("_source").has("body"));
            assertFalse(hit.path("_source").has("secret"));
        }
    }

    @Test
    public void nestedRescoreAndExplain() {
        try (
            LocalCluster cluster = start("filter_level", true);
            TestRestClient admin = cluster.getRestClient(ADMIN);
            TestRestClient alice = cluster.getRestClient(ALICE)
        ) {
            seed(admin, 1);
            String nested = """
                {"query":{"nested":{"path":"parts","query":{"term":{"parts.body":"blue"}}}}}
                """;
            String rescore = """
                {"query":{"match_all":{}},"rescore":{"window_size":10,"query":{"rescore_query":{"term":{"body":"blue"}}}}}
                """;
            String explain = """
                {"query":{"term":{"body":"blue"}},"explain":true}
                """;
            for (String type : TYPES) {
                for (String query : List.of(nested, rescore, explain)) {
                    same(scores(admin, "refa", type, query), scores(alice, "docs", type, query));
                }
                String path = "/_search?search_type=" + type;
                JsonNode actual = alice.postJson("docs" + path, explain).bodyAsJsonNode().at("/hits/hits/0/_explanation");
                assertTrue(actual.toString(), actual.has("value"));
                assertEquals(scores(admin, "refa", type, MATCH).get("1"), actual.path("value").asDouble(), 1e-5);
            }
        }
    }

    @Test
    public void adaptiveLookup() {
        try (
            LocalCluster cluster = start("adaptive", true);
            TestRestClient admin = cluster.getRestClient(ADMIN);
            TestRestClient lookup = cluster.getRestClient(LOOKUP)
        ) {
            seed(admin, 2);
            for (String type : TYPES) {
                same(scores(admin, "refa", type, MATCH), scores(lookup, "docs", type, MATCH));
            }
        }
    }
}
