/*
 * Copyright OpenSearch Contributors
 * SPDX-License-Identifier: Apache-2.0
 */
package org.opensearch.security.dlsfls;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.apache.lucene.analysis.Analyzer;
import org.apache.lucene.analysis.core.WhitespaceTokenizer;
import org.apache.lucene.analysis.synonym.SynonymGraphFilter;
import org.apache.lucene.analysis.synonym.SynonymMap;
import org.apache.lucene.util.CharsRef;
import org.junit.Test;

import org.opensearch.index.analysis.AbstractIndexAnalyzerProvider;
import org.opensearch.index.analysis.AnalyzerProvider;
import org.opensearch.indices.analysis.AnalysisModule.AnalysisProvider;
import org.opensearch.plugins.AnalysisPlugin;
import org.opensearch.plugins.Plugin;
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

public class LuceneDlsStatisticsTest {
    private static final List<String> TYPES = List.of("query_then_fetch", "dfs_query_then_fetch");
    private static final User ADMIN = new User("admin").roles(ALL_ACCESS);
    private static final User ALICE = user("alice", "a");
    private static final User BOB = user("bob", "b");
    private static final User NONE = user("none", "none");
    private static final User FIELDS = new User("fields").roles(
        new Role("fields").clusterPermissions("cluster_composite_ops_ro")
            .indexPermissions("read")
            .dls(policy("a"))
            .fls("!secret")
            .on("docs")
    );
    private static final String TERM = """
        {"term":{"body":"blue"}}
        """;
    private static final List<String> QUERIES = List.of(TERM, """
        {"match_phrase":{"body":"blue sky"}}
        """, """
        {"match":{"body":{"query":"blue","analyzer":"syn"}}}
        """, """
        {"match_phrase":{"body":{"query":"blue sky","analyzer":"syn"}}}
        """, """
        {"multi_match":{"query":"blue sky","fields":["body","title"],"type":"cross_fields"}}
        """, """
        {"fuzzy":{"body":{"value":"blua","fuzziness":1,"max_expansions":1}}}
        """, """
        {"fuzzy":{"body":{"value":"blua","fuzziness":1,"max_expansions":5}}}
        """, """
        {"combined_fields":{"query":"blue","fields":["body","other"]}}
        """, """
        {"nested":{"path":"parts","query":{"term":{"parts.body":"blue"}}}}
        """);

    private static String policy(String tenant) {
        return """
            {"term":{"tenant":"%s"}}
            """.formatted(tenant);
    }

    private static User user(String name, String tenant) {
        return new User(name).roles(
            new Role(name).clusterPermissions("cluster_composite_ops_ro").indexPermissions("read").dls(policy(tenant)).on("docs", "refa")
        );
    }

    public static class Synonyms extends Plugin implements AnalysisPlugin {
        @Override
        public Map<String, AnalysisProvider<AnalyzerProvider<? extends Analyzer>>> getAnalyzers() {
            return Map.of("syn", (index, env, name, settings) -> {
                SynonymMap.Builder builder = new SynonymMap.Builder(true);
                builder.add(new CharsRef("blue"), new CharsRef("azure"), true);
                SynonymMap synonyms = builder.build();
                return new AbstractIndexAnalyzerProvider<Analyzer>(index, name, settings) {
                    @Override
                    public Analyzer get() {
                        return new Analyzer() {
                            @Override
                            protected TokenStreamComponents createComponents(String field) {
                                var tokenizer = new WhitespaceTokenizer();
                                return new TokenStreamComponents(tokenizer, new SynonymGraphFilter(tokenizer, synonyms, false));
                            }
                        };
                    }
                };
            });
        }
    }

    private static LocalCluster start(boolean enabled) {
        return start(enabled, "lucene_level");
    }

    private static LocalCluster start(boolean enabled, String mode) {
        assertTrue(org.apache.lucene.index.Terms.class.desiredAssertionStatus());
        Map<String, Object> settings = new LinkedHashMap<>();
        settings.put(ConfigConstants.SECURITY_DLS_MODE, mode);
        if (enabled) settings.put(SecuritySettings.LUCENE_DLS_STATISTICS.getKey(), true);
        LocalCluster cluster = new LocalCluster.Builder().clusterManager(ClusterManager.SINGLENODE)
            .plugin(Synonyms.class)
            .anonymousAuth(false)
            .authc(AUTHC_HTTPBASIC_INTERNAL)
            .users(ADMIN, ALICE, BOB, NONE, FIELDS)
            .nodeSettings(settings)
            .build();
        cluster.before();
        return cluster;
    }

    private static void seed(TestRestClient admin, int shards) {
        for (String index : List.of("docs", "refa", "refb")) {
            var response = admin.putJson(index, """
                {"settings":{"number_of_shards":%1$d,"number_of_routing_shards":%1$d,"number_of_replicas":0},
                 "mappings":{"properties":{"tenant":{"type":"keyword"},"body":{"type":"text"},"title":{"type":"text"},
                 "other":{"type":"text"},"parts":{"type":"nested","properties":{"body":{"type":"text"}}}}}}
                """.formatted(shards));
            assertEquals(response.getBody(), 200, response.getStatusCode());
        }
        add(admin, 1, "a", "blue sky blue", "red");
        add(admin, 2, "a", "azure sky", "blue sky");
        add(admin, 3, "b", "blua blue hidden", "blue");
        add(admin, 4, "b", "hidden blua", "red");
        add(admin, 9, "a", "blue deleted", "blue");
        assertEquals(200, admin.post("_refresh").getStatusCode());
        assertEquals(200, admin.delete("docs/_doc/9?routing=a").getStatusCode());
        add(admin, 5, "a", "blub red", "blue sky");
        add(admin, 15, "a", "blue", "red");
        add(admin, 6, "a", "blue sky yellow green", "green");
        add(admin, 7, "b", "blue blue blue sky", "blue");
        assertEquals(200, admin.post("_refresh").getStatusCode());
    }

    private static void add(TestRestClient admin, int id, String tenant, String body, String title) {
        String source = """
            {"tenant":"%s","body":"%s","title":"%s","secret":"hidden","parts":[{"body":"%s"}]%s}
            """.formatted(tenant, body, title, body, tenant.equals("b") ? ",\"other\":\"blue\"" : "");
        for (String index : id == 9 ? List.of("docs") : List.of("docs", "ref" + tenant)) {
            var response = admin.putJson(index + "/_doc/" + id + "?routing=" + (id % 2 == 1 ? "a" : "b"), source);
            assertEquals(response.getBody(), 201, response.getStatusCode());
        }
    }

    private static Map<String, Double> scores(TestRestClient client, String index, String type, String query) {
        var response = client.postJson(
            index + "/_search?request_cache=true&allow_partial_search_results=false&search_type=" + type,
            "{\"query\":" + query + "}"
        );
        assertEquals(query + response.getBody(), 200, response.getStatusCode());
        JsonNode json = response.bodyAsJsonNode();
        Map<String, Double> result = new LinkedHashMap<>();
        for (JsonNode hit : json.at("/hits/hits"))
            result.put(hit.path("_id").asText(), hit.path("_score").asDouble());
        assertEquals(json.toString(), json.at("/hits/total/value").asInt(), result.size());
        return result;
    }

    private static void same(String label, Map<String, Double> expected, Map<String, Double> actual) {
        String detail = label + " expected " + expected + " actual " + actual;
        assertFalse(detail, expected.isEmpty());
        assertEquals(detail, expected.keySet(), actual.keySet());
        expected.forEach((id, score) -> assertEquals(detail, score, actual.get(id), 1e-5));
    }

    @Test
    public void queryFamilies() {
        try (
            LocalCluster cluster = start(true);
            TestRestClient admin = cluster.getRestClient(ADMIN);
            TestRestClient alice = cluster.getRestClient(ALICE)
        ) {
            seed(admin, 2);

            for (String type : TYPES) {
                for (String query : QUERIES) {
                    var expected = scores(admin, "refa", type, query);
                    var actual = scores(alice, "docs", type, query);
                    same(type + query, expected, actual);
                }
            }
        }
    }

    @Test
    public void defaultUsesUnrestrictedStatisticsAndScoresTheRole() {
        try (
            LocalCluster cluster = start(false);
            TestRestClient admin = cluster.getRestClient(ADMIN);
            TestRestClient alice = cluster.getRestClient(ALICE)
        ) {
            seed(admin, 1);
            for (String type : TYPES) {
                var all = scores(admin, "docs", type, TERM);
                var restricted = scores(alice, "docs", type, TERM);
                assertEquals(scores(admin, "refa", type, TERM).keySet(), restricted.keySet());
                restricted.forEach((id, score) -> assertEquals(type, all.get(id) + 1, score, 1e-5));
            }
        }
    }

    @Test
    public void filterLevelIsUnchanged() {
        var baseline = filterLevelScores(false);
        var enabled = filterLevelScores(true);
        for (String type : TYPES) {
            same(type, baseline.get(type), enabled.get(type));
        }
    }

    private static Map<String, Map<String, Double>> filterLevelScores(boolean enabled) {
        try (
            LocalCluster cluster = start(enabled, "filter_level");
            TestRestClient admin = cluster.getRestClient(ADMIN);
            TestRestClient alice = cluster.getRestClient(ALICE)
        ) {
            seed(admin, 1);
            Map<String, Map<String, Double>> results = new LinkedHashMap<>();
            for (String type : TYPES) {
                results.put(type, scores(alice, "docs", type, TERM));
                assertEquals(scores(admin, "refa", type, TERM).keySet(), results.get(type).keySet());
            }
            return results;
        }
    }

    private static long cacheHits(TestRestClient admin) {
        var response = admin.get("docs/_stats/request_cache");
        assertEquals(response.getBody(), 200, response.getStatusCode());
        var hits = response.bodyAsJsonNode().at("/indices/docs/total/request_cache/hit_count");
        assertTrue(hits.isNumber());
        return hits.asLong();
    }

    @Test
    public void switchUsers() {
        try (
            LocalCluster cluster = start(true);
            TestRestClient admin = cluster.getRestClient(ADMIN);
            TestRestClient alice = cluster.getRestClient(ALICE);
            TestRestClient bob = cluster.getRestClient(BOB);
            TestRestClient none = cluster.getRestClient(NONE);
            TestRestClient fields = cluster.getRestClient(FIELDS)
        ) {
            seed(admin, 1);
            var response = fields.postJson("docs/_search", "{}");
            assertEquals(response.getBody(), 200, response.getStatusCode());
            var source = response.bodyAsJsonNode().at("/hits/hits/0/_source");
            assertTrue(source.has("body"));
            assertFalse(source.has("secret"));
            for (String type : TYPES) {
                var a = scores(admin, "refa", type, TERM);
                var b = scores(admin, "refb", type, TERM);
                var all = scores(admin, "docs", type, TERM);
                same(type, a, scores(alice, "refa", type, TERM));
                long hits = cacheHits(admin);
                for (int i = 0; i < 3; i++) {
                    same(type, a, scores(alice, "docs", type, TERM));
                    same(type, b, scores(bob, "docs", type, TERM));
                    assertTrue(scores(none, "docs", type, TERM).isEmpty());
                }
                assertEquals(hits, cacheHits(admin));
                same(type, all, scores(admin, "docs", type, TERM));
                same(type, a, scores(fields, "docs", type, TERM));
                assertTrue(scores(alice, "docs", type, TERM.replace("blue", "hidden")).isEmpty());
                add(admin, 10 + TYPES.indexOf(type), "b", "blue blue blue", "blue");
                assertEquals(200, admin.post("_refresh").getStatusCode());
                same(type, a, scores(alice, "docs", type, TERM));
                assertNotEquals(all.get("1"), scores(admin, "docs", type, TERM).get("1"), 1e-5);
            }
        }
    }
}
