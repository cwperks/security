/*
 * Copyright OpenSearch Contributors
 * SPDX-License-Identifier: Apache-2.0
 */
package org.opensearch.security.configuration;

import java.io.IOException;
import java.util.List;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import org.apache.lucene.analysis.standard.StandardAnalyzer;
import org.apache.lucene.document.Field;
import org.apache.lucene.document.StringField;
import org.apache.lucene.index.DirectoryReader;
import org.apache.lucene.index.IndexWriter;
import org.apache.lucene.index.IndexWriterConfig;
import org.apache.lucene.index.NoMergePolicy;
import org.apache.lucene.index.Term;
import org.apache.lucene.search.IndexSearcher;
import org.apache.lucene.search.ScoreMode;
import org.apache.lucene.search.TermQuery;
import org.apache.lucene.search.Weight;
import org.apache.lucene.store.ByteBuffersDirectory;
import org.apache.lucene.util.Bits;
import org.junit.Test;

import org.opensearch.common.settings.Settings;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.search.aggregations.bucket.terms.LiveDocsBucketScope;
import org.opensearch.security.privileges.dlsfls.FieldMasking;
import org.opensearch.security.privileges.dlsfls.FieldPrivileges;
import org.opensearch.security.support.ConfigConstants;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;

public class LiveBucketReaderTest {
    @Test
    public void evaluatesPolicyOnlyWhenRequestedAndReusesMatches() throws Exception {
        var thread = new ThreadContext(Settings.EMPTY);
        thread.putTransient(ConfigConstants.OPENDISTRO_SECURITY_ACTION_NAME, "indices:data/read/search[phase/query]");
        var evaluations = new AtomicInteger();
        var policy = new TermQuery(new Term("tenant", "a")) {
            @Override
            public Weight createWeight(IndexSearcher searcher, ScoreMode mode, float boost) throws IOException {
                evaluations.incrementAndGet();
                return super.createWeight(searcher, mode, boost);
            }
        };
        try (
            var directory = new ByteBuffersDirectory();
            var writer = new IndexWriter(directory, new IndexWriterConfig(new StandardAnalyzer()).setMergePolicy(NoMergePolicy.INSTANCE))
        ) {
            for (String tenant : List.of("a", "b")) {
                writer.addDocument(List.of(new StringField("tenant", tenant, Field.Store.NO)));
            }
            writer.addDocument(List.of(new StringField("tenant", "a", Field.Store.NO), new StringField("id", "deleted", Field.Store.NO)));
            writer.commit();
            writer.deleteDocuments(new Term("id", "deleted"));
            try (
                var reader = new LiveBucketReader(
                    new DlsFlsFilterLeafReader.DlsFlsDirectoryReader(
                        DirectoryReader.open(writer),
                        FieldPrivileges.FlsRule.ALLOW_ALL,
                        policy,
                        null,
                        thread,
                        null,
                        null,
                        FieldMasking.FieldMaskingRule.ALLOW_ALL,
                        null,
                        Set.of()
                    )
                )
            ) {
                assertTrue(LiveDocsBucketScope.applies(reader));
                var leaf = reader.leaves().getFirst();
                assertEquals(2, leaf.reader().numDocs());
                assertEquals(0, evaluations.get());
                assertEquals(3, leaf.reader().maxDoc());
                var ready = new CyclicBarrier(2);
                try (var pool = Executors.newFixedThreadPool(2)) {
                    Callable<Bits> collect = () -> {
                        ready.await(10, TimeUnit.SECONDS);
                        return LiveDocsBucketScope.candidates(reader, leaf);
                    };
                    var left = pool.submit(collect);
                    var right = pool.submit(collect);
                    var first = left.get(10, TimeUnit.SECONDS);
                    assertSame(first, right.get(10, TimeUnit.SECONDS));
                    assertTrue(first.get(0));
                    assertFalse(first.get(1));
                    assertFalse(first.get(2)); // Deleted policy match.
                    assertSame(first, LiveDocsBucketScope.candidates(reader, leaf));
                    assertEquals(1, evaluations.get());
                }
            }
        }
    }
}
