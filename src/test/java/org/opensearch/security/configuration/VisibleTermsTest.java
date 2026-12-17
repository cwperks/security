/*
 * Copyright OpenSearch Contributors
 * SPDX-License-Identifier: Apache-2.0
 */
package org.opensearch.security.configuration;

import java.io.IOException;
import java.util.Set;

import org.apache.lucene.analysis.standard.StandardAnalyzer;
import org.apache.lucene.document.Document;
import org.apache.lucene.document.Field;
import org.apache.lucene.document.StringField;
import org.apache.lucene.document.TextField;
import org.apache.lucene.index.DirectoryReader;
import org.apache.lucene.index.IndexWriter;
import org.apache.lucene.index.IndexWriterConfig;
import org.apache.lucene.index.LeafReader;
import org.apache.lucene.index.NoMergePolicy;
import org.apache.lucene.index.PostingsEnum;
import org.apache.lucene.index.Term;
import org.apache.lucene.index.Terms;
import org.apache.lucene.index.TermsEnum;
import org.apache.lucene.search.IndexSearcher;
import org.apache.lucene.search.MultiPhraseQuery;
import org.apache.lucene.search.SynonymQuery;
import org.apache.lucene.search.TermQuery;
import org.apache.lucene.store.ByteBuffersDirectory;
import org.apache.lucene.util.BytesRef;
import org.apache.lucene.util.FixedBitSet;
import org.apache.lucene.util.automaton.CompiledAutomaton;
import org.apache.lucene.util.automaton.RegExp;
import org.junit.Test;

import org.opensearch.common.settings.Settings;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.security.privileges.dlsfls.FieldMasking;
import org.opensearch.security.privileges.dlsfls.FieldPrivileges;
import org.opensearch.security.securityconf.impl.v7.RoleV7;
import org.opensearch.security.support.ConfigConstants;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotSame;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

public class VisibleTermsTest {
    private static DirectoryReader index(ByteBuffersDirectory dir, boolean reference) throws IOException {
        try (
            IndexWriter writer = new IndexWriter(dir, new IndexWriterConfig(new StandardAnalyzer()).setMergePolicy(NoMergePolicy.INSTANCE))
        ) {
            add(writer, "a", "blue blue cyan");
            add(writer, "a", "blue red");
            if (!reference) {
                add(writer, "b", "amber blue brown rust");
                add(writer, "a", "deleted blue");
                writer.commit();
                writer.deleteDocuments(new Term("body", "deleted"));
            }
        }
        return DirectoryReader.open(dir);
    }

    private static void add(IndexWriter writer, String tenant, String text) throws IOException {
        Document document = new Document();
        document.add(new StringField("tenant", tenant, Field.Store.NO));
        document.add(new TextField("body", text, Field.Store.NO));
        if (tenant.equals("b")) document.add(new TextField("other", text, Field.Store.NO));
        writer.addDocument(document);
    }

    private static LeafReader wrap(LeafReader leaf, String tenant, FieldMasking.FieldMaskingRule masking) {
        return wrap(leaf, tenant, masking, new VisibleFieldStatsCache());
    }

    private static LeafReader wrap(LeafReader leaf, String tenant, FieldMasking.FieldMaskingRule masking, VisibleFieldStatsCache cache) {
        return wrap(leaf, tenant, masking, cache, FieldPrivileges.FlsRule.ALLOW_ALL);
    }

    private static LeafReader wrap(
        LeafReader leaf,
        String tenant,
        FieldMasking.FieldMaskingRule masking,
        VisibleFieldStatsCache cache,
        FieldPrivileges.FlsRule fls
    ) {
        ThreadContext thread = new ThreadContext(Settings.EMPTY);
        thread.putTransient(ConfigConstants.OPENDISTRO_SECURITY_ACTION_NAME, "indices:data/read/search[phase/query]");
        return new DlsFlsFilterLeafReader(
            leaf,
            fls,
            new TermQuery(new Term("tenant", tenant)),
            null,
            thread,
            null,
            null,
            masking,
            null,
            Set.of(),
            cache
        );
    }

    @Test
    public void allVisibleLeafStillHonorsFieldRestrictions() throws Exception {
        try (var dir = new ByteBuffersDirectory(); var writer = new IndexWriter(dir, new IndexWriterConfig(new StandardAnalyzer()))) {
            var doc = new Document();
            doc.add(new StringField("tenant", "a", Field.Store.NO));
            for (String name : Set.of("body", "private")) {
                doc.add(new TextField(name, "blue blue", Field.Store.NO));
                doc.add(new StringField("_field_names", name, Field.Store.NO));
            }
            writer.addDocument(doc);
            try (var index = DirectoryReader.open(writer)) {
                var raw = index.leaves().getFirst().reader();
                var role = new RoleV7.Index();
                role.setFls(java.util.List.of("!private"));
                var restricted = wrap(
                    raw,
                    "a",
                    FieldMasking.FieldMaskingRule.ALLOW_ALL,
                    new VisibleFieldStatsCache(),
                    FieldPrivileges.FlsRule.from(role)
                );
                assertEquals(1, restricted.numDocs());
                assertFalse(restricted.terms("body") instanceof VisibleTerms);
                assertEquals(2, restricted.terms("body").getSumTotalTermFreq());
                assertNull(restricted.terms("private"));
                assertEquals(1, restricted.terms("_field_names").size());
                assertEquals("body", restricted.terms("_field_names").iterator().next().utf8ToString());
                var masked = wrap(raw, "a", FieldMasking.FieldMaskingRule.of(FieldMasking.Config.DEFAULT, "body"));
                assertNull(masked.terms("body"));
            }
        }
    }

    @Test
    public void countsShortAndLongPostingsAgainstTheSamePopulation() throws IOException {
        try (var dir = new ByteBuffersDirectory(); var writer = new IndexWriter(dir, new IndexWriterConfig(new StandardAnalyzer()))) {
            add(writer, "a", "common rare rare");
            add(writer, "a", "common");
            add(writer, "b", "common rare hidden");
            try (var index = DirectoryReader.open(writer)) {
                var reader = wrap(index.leaves().getFirst().reader(), "a", FieldMasking.FieldMaskingRule.ALLOW_ALL);
                Terms terms = reader.terms("body");
                assertEquals(2, terms.size());
                assertEquals(2, terms.getDocCount());
                assertEquals(3, terms.getSumDocFreq());
                assertEquals(4, terms.getSumTotalTermFreq());
                TermsEnum iterator = terms.iterator();
                assertTrue(iterator.seekExact(new BytesRef("rare")));
                assertEquals(1, iterator.docFreq());
                assertEquals(2, iterator.totalTermFreq());
                assertFalse(iterator.seekExact(new BytesRef("hidden")));
                assertTrue(iterator.seekExact(new BytesRef("common")));
                assertEquals(2, iterator.docFreq());
                assertEquals(2, iterator.totalTermFreq());
            }
        }
    }

    @Test
    public void reusesOnlyFieldTotalsForTheSameVisibleDocuments() throws Exception {
        var cache = new VisibleFieldStatsCache();
        try (var dir = new ByteBuffersDirectory(); var full = index(dir, false); var reopened = DirectoryReader.open(dir)) {
            var raw = full.leaves().getFirst().reader();
            var first = wrap(raw, "a", FieldMasking.FieldMaskingRule.ALLOW_ALL, cache).terms("body");
            var again = wrap(raw, "a", FieldMasking.FieldMaskingRule.ALLOW_ALL, cache).terms("body");
            assertNotSame(first, again);
            assertSame(first.getStats(), again.getStats());
            assertEquals(5, first.getSumTotalTermFreq());
            var other = wrap(raw, "b", FieldMasking.FieldMaskingRule.ALLOW_ALL, cache);
            assertEquals(4, other.terms("body").getSumTotalTermFreq());
            assertEquals(1, other.terms("tenant").getSumTotalTermFreq());
            assertNull(wrap(raw, "a", FieldMasking.FieldMaskingRule.of(FieldMasking.Config.DEFAULT, "body"), cache).terms("body"));
            var fresh = wrap(reopened.leaves().getFirst().reader(), "a", FieldMasking.FieldMaskingRule.ALLOW_ALL, cache);
            assertNotSame(first.getStats(), fresh.terms("body").getStats());
        }
    }

    @Test
    public void sameSizePopulationsStaySeparate() throws IOException {
        var cache = new VisibleFieldStatsCache();
        try (
            var dir = new ByteBuffersDirectory();
            var writer = new IndexWriter(dir, new IndexWriterConfig(new StandardAnalyzer()).setMergePolicy(NoMergePolicy.INSTANCE))
        ) {
            add(writer, "a", "blue");
            add(writer, "b", "blue blue blue");
            try (var before = DirectoryReader.open(writer)) {
                var raw = before.leaves().getFirst().reader();
                var a = wrap(raw, "a", FieldMasking.FieldMaskingRule.ALLOW_ALL, cache).terms("body");
                var b = wrap(raw, "b", FieldMasking.FieldMaskingRule.ALLOW_ALL, cache).terms("body");
                assertEquals(1, a.getSumTotalTermFreq());
                assertEquals(3, b.getSumTotalTermFreq());

                // Deleting B changes the reader generation while A's visible bits stay identical.
                writer.deleteDocuments(new Term("tenant", "b"));
                try (var after = DirectoryReader.openIfChanged(before, writer)) {
                    var refreshed = after.leaves().getFirst().reader();
                    assertSame(raw.getCoreCacheHelper().getKey(), refreshed.getCoreCacheHelper().getKey());
                    var current = wrap(refreshed, "a", FieldMasking.FieldMaskingRule.ALLOW_ALL, cache);
                    // All remaining live docs are visible, but Lucene still counts the deleted postings.
                    assertEquals(4, refreshed.terms("body").getSumTotalTermFreq());
                    assertEquals(1, current.terms("body").getSumTotalTermFreq());
                    assertNotSame(a.getStats(), current.terms("body").getStats());
                    assertNull(wrap(refreshed, "b", FieldMasking.FieldMaskingRule.ALLOW_ALL, cache).terms("body"));
                }
            }
        }
    }

    @Test
    public void skipsUnshareableFieldsAndFailedScans() throws IOException {
        var cache = new VisibleFieldStatsCache();
        try (var dir = new ByteBuffersDirectory(); var full = index(dir, false)) {
            var reader = full.leaves().getFirst().reader().getReaderCacheHelper();
            var bits = new FixedBitSet(4);
            bits.set(0);
            var first = new VisibleTerms.Stats(1, 1, 1, 1);
            var second = new VisibleTerms.Stats(2, 1, 2, 2);
            assertSame(first, cache.get(null, "body", bits, () -> first));
            assertSame(second, cache.get(null, "body", bits, () -> second));
            assertSame(first, cache.get(reader, "_field_names", bits, () -> first));
            assertSame(second, cache.get(reader, "_field_names", bits, () -> second));
            assertThrows(IOException.class, () -> cache.get(reader, "body", bits, () -> { throw new IOException("scan failed"); }));
            assertSame(first, cache.get(reader, "body", bits, () -> first));
            bits.set(1);
            assertSame(second, cache.get(reader, "body", bits, () -> second));
            bits.clear(1);
            assertSame(first, cache.get(reader, "body", bits, () -> second));
        }
    }

    @Test
    public void nativeQueriesUseVisibleFrequencies() throws IOException {
        try (
            var dir = new ByteBuffersDirectory();
            var ref = new ByteBuffersDirectory();
            var full = index(dir, false);
            var physical = index(ref, true)
        ) {
            var actual = new IndexSearcher(wrap(full.leaves().getFirst().reader(), "a", FieldMasking.FieldMaskingRule.ALLOW_ALL));
            var expected = new IndexSearcher(physical);
            Term blue = new Term("body", "blue");
            Term red = new Term("body", "red");
            Term hidden = new Term("body", "brown");
            var synonyms = new SynonymQuery.Builder("body").addTerm(blue).addTerm(red).addTerm(hidden).build();
            var phrase = new MultiPhraseQuery.Builder().add(blue).add(new Term[] { red, hidden, new Term("body", "cyan") }).build();
            for (var query : java.util.List.of(synonyms, phrase)) {
                var hits = actual.search(query, 10).scoreDocs;
                var reference = expected.search(query, 10).scoreDocs;
                assertEquals(2, hits.length);
                assertEquals(reference.length, hits.length);
                for (int i = 0; i < hits.length; i++) {
                    assertEquals(reference[i].doc, hits[i].doc);
                    assertEquals(reference[i].score, hits[i].score, 1e-5);
                }
            }
            assertEquals(2, actual.count(new TermQuery(blue)));
            assertEquals(0, actual.count(new TermQuery(hidden)));
            assertEquals(4, actual.collectionStatistics("body").maxDoc());
            assertEquals(2, expected.collectionStatistics("body").maxDoc());
            assertEquals(2, actual.collectionStatistics("body").docCount());
        }
    }

    @Test
    public void countsAndSeeks() throws Exception {
        assertTrue(Terms.class.desiredAssertionStatus());
        try (
            var dir = new ByteBuffersDirectory();
            var ref = new ByteBuffersDirectory();
            var full = index(dir, false);
            var physical = index(ref, true)
        ) {
            LeafReader raw = full.leaves().getFirst().reader();
            LeafReader reader = wrap(raw, "a", FieldMasking.FieldMaskingRule.ALLOW_ALL);
            assertEquals(4, reader.maxDoc());
            assertEquals(2, reader.numDocs());
            assertNull(reader.terms("other"));
            assertNull(wrap(raw, "none", FieldMasking.FieldMaskingRule.ALLOW_ALL).terms("body"));
            assertNull(wrap(raw, "a", FieldMasking.FieldMaskingRule.of(FieldMasking.Config.DEFAULT, "body")).terms("body"));
            Terms expected = physical.leaves().getFirst().reader().terms("body");
            Terms terms = reader.terms("body");
            assertSame(terms, reader.terms("body"));
            assertEquals(expected.size(), terms.size());
            assertEquals(expected.getDocCount(), terms.getDocCount());
            assertEquals(expected.getSumDocFreq(), terms.getSumDocFreq());
            assertEquals(expected.getSumTotalTermFreq(), terms.getSumTotalTermFreq());
            assertEquals(expected.getMin(), terms.getMin());
            assertEquals(expected.getMax(), terms.getMax());
            TermsEnum actual = terms.iterator();
            TermsEnum reference = expected.iterator();
            while (reference.next() != null) {
                assertEquals(reference.term(), actual.next());
                assertEquals(reference.docFreq(), actual.docFreq());
                assertEquals(reference.totalTermFreq(), actual.totalTermFreq());
            }
            assertNull(actual.next());
            var blue = new BytesRef("blue");
            var hidden = new BytesRef("brown");
            var seek = terms.iterator();
            assertFalse(seek.seekExact(hidden));
            assertFalse(seek.seekExact(new BytesRef("deleted")));
            var prepared = seek.prepareSeekExact(hidden);
            assertTrue(prepared == null || !prepared.get());
            assertTrue(seek.prepareSeekExact(blue).get());
            assertEquals(2, seek.docFreq());
            assertEquals(3, seek.totalTermFreq());
            var state = seek.termState();
            assertEquals(TermsEnum.SeekStatus.NOT_FOUND, seek.seekCeil(hidden));
            assertEquals("cyan", seek.term().utf8ToString());
            assertEquals(TermsEnum.SeekStatus.END, seek.seekCeil(new BytesRef("rust")));
            assertEquals(TermsEnum.SeekStatus.FOUND, seek.seekCeil(blue));
            var restored = terms.iterator();
            restored.seekExact(blue, state);
            assertEquals(2, restored.docFreq());
            assertEquals(3, restored.totalTermFreq());
            assertThrows(UnsupportedOperationException.class, restored::ord);
            assertThrows(UnsupportedOperationException.class, () -> restored.seekExact(0L));
            var rawTerms = raw.terms("body").iterator();
            assertTrue(rawTerms.seekExact(hidden));
            assertThrows(IllegalArgumentException.class, () -> terms.iterator().seekExact(hidden, rawTerms.termState()));
            var automaton = new CompiledAutomaton(new RegExp("b.*").toAutomaton());
            var intersection = terms.intersect(automaton, null);
            assertEquals(blue, intersection.next());
            assertEquals(2, intersection.docFreq());
            assertNull(intersection.next());
            assertNull(terms.intersect(automaton, blue).next());
            var postings = restored.postings(null, PostingsEnum.FREQS);
            int count = 0, live = 0;
            for (int doc = postings.nextDoc(); doc != PostingsEnum.NO_MORE_DOCS; doc = postings.nextDoc()) {
                count++;
                if (reader.getLiveDocs().get(doc)) live++;
            }
            assertEquals(4, count);
            assertEquals(2, live);
        }
    }
}
