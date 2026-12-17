/*
 * Copyright OpenSearch Contributors
 * SPDX-License-Identifier: Apache-2.0
 */
package org.opensearch.security.configuration;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

import org.apache.lucene.analysis.standard.StandardAnalyzer;
import org.apache.lucene.document.Document;
import org.apache.lucene.document.Field;
import org.apache.lucene.document.SortedNumericDocValuesField;
import org.apache.lucene.document.SortedSetDocValuesField;
import org.apache.lucene.document.StringField;
import org.apache.lucene.index.DirectoryReader;
import org.apache.lucene.index.FilterDirectoryReader;
import org.apache.lucene.index.IndexWriter;
import org.apache.lucene.index.IndexWriterConfig;
import org.apache.lucene.index.LeafReader;
import org.apache.lucene.index.MultiDocValues;
import org.apache.lucene.index.NoMergePolicy;
import org.apache.lucene.index.SortedSetDocValues;
import org.apache.lucene.index.Term;
import org.apache.lucene.search.IndexSearcher;
import org.apache.lucene.search.MatchAllDocsQuery;
import org.apache.lucene.store.ByteBuffersDirectory;
import org.apache.lucene.util.BytesRef;
import org.apache.lucene.util.automaton.CompiledAutomaton;
import org.apache.lucene.util.automaton.RegExp;
import org.junit.Test;

import org.opensearch.core.indices.breaker.NoneCircuitBreakerService;
import org.opensearch.index.fielddata.IndexFieldDataCache;
import org.opensearch.index.fielddata.IndexOrdinalsFieldData;
import org.opensearch.index.fielddata.plain.ReaderLocalOrdinalsDirectoryReader;
import org.opensearch.index.fielddata.plain.SortedSetOrdinalsIndexFieldData;
import org.opensearch.search.aggregations.support.CoreValuesSourceType;
import org.opensearch.security.privileges.dlsfls.FieldMasking;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotSame;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;

public class VisibleDocValuesTest {
    private static void add(IndexWriter writer, String id, String tenant, long value, String... labels) throws IOException {
        var doc = new Document();
        doc.add(new StringField("tenant", tenant, Field.Store.NO));
        doc.add(new StringField("id", id, Field.Store.NO));
        doc.add(new SortedSetDocValuesField("id", new BytesRef(id)));
        for (String label : labels)
            doc.add(new SortedSetDocValuesField("tags", new BytesRef(label)));
        doc.add(new SortedNumericDocValuesField("values", value));
        doc.add(new SortedNumericDocValuesField("values", value + 1));
        writer.addDocument(doc);
    }

    private static void seed(ByteBuffersDirectory dir, String only) throws IOException {
        try (var writer = new IndexWriter(dir, new IndexWriterConfig(new StandardAnalyzer()).setMergePolicy(NoMergePolicy.INSTANCE))) {
            if (only == null || only.equals("b")) add(writer, "b1", "b", 20, "amber", "brown");
            if (only == null || only.equals("a")) add(writer, "a1", "a", 10, "blue", "red");
            if (only == null) add(writer, "removed", "a", 90, "deleted");
            writer.commit();
            if (only == null || only.equals("a")) add(writer, "a2", "a", 30, "blue", "green");
            if (only == null || only.equals("c")) add(writer, "c1", "c", 50, "orange");
            if (only == null || only.equals("b")) add(writer, "b2", "b", 40, "green", "yellow");
            writer.commit();
            if (only == null) writer.deleteDocuments(new Term("id", "removed"));
        }
    }

    private static DirectoryReader project(DirectoryReader source, String tenant) throws IOException {
        // Like IndexShard, give each view an independently closeable wrapper over the shared reader.
        var delegate = new FilterDirectoryReader(source, new FilterDirectoryReader.SubReaderWrapper() {
            @Override
            public LeafReader wrap(LeafReader leaf) {
                return leaf;
            }
        }) {
            @Override
            protected void doClose() {}

            @Override
            public CacheHelper getReaderCacheHelper() {
                return in.getReaderCacheHelper();
            }

            @Override
            protected DirectoryReader doWrapDirectoryReader(DirectoryReader reader) {
                throw new UnsupportedOperationException();
            }
        };
        return new ReaderLocalOrdinalsDirectoryReader(delegate, new FilterDirectoryReader.SubReaderWrapper() {
            @Override
            public LeafReader wrap(LeafReader leaf) {
                return new VisibleDocValuesReader(VisibleTermsTest.wrap(leaf, tenant, FieldMasking.FieldMaskingRule.ALLOW_ALL));
            }
        }) {
            @Override
            protected DirectoryReader doWrapDirectoryReader(DirectoryReader reader) {
                throw new UnsupportedOperationException();
            }

            @Override
            public CacheHelper getReaderCacheHelper() {
                return in.getReaderCacheHelper();
            }
        };
    }

    private static List<String> dictionary(SortedSetDocValues values) throws IOException {
        var result = new ArrayList<String>();
        for (long i = 0; i < values.getValueCount(); i++) {
            BytesRef term = BytesRef.deepCopyOf(values.lookupOrd(i));
            result.add(term.utf8ToString());
            assertEquals(i, values.lookupTerm(term));
        }
        return result;
    }

    @Test
    public void leafDictionaryAndIteration() throws Exception {
        try (var dir = new ByteBuffersDirectory()) {
            seed(dir, null);
            try (var raw = DirectoryReader.open(dir); var a = project(raw, "a")) {
                LeafReader leaf = a.leaves().getFirst().reader();
                var tags = leaf.getSortedSetDocValues("tags");
                assertEquals(List.of("blue", "red"), dictionary(tags));
                assertEquals(-2, tags.lookupTerm(new BytesRef("brown")));
                var terms = tags.intersect(new CompiledAutomaton(new RegExp("b.*").toAutomaton()));
                assertEquals(new BytesRef("blue"), terms.next());
                assertNull(terms.next());
                assertFalse(tags.advanceExact(0));
                assertEquals(0, tags.docID());
                assertEquals(1, tags.nextDoc());
                assertEquals(0, tags.nextOrd());
                assertEquals(1, tags.nextOrd());
                assertEquals(SortedSetDocValues.NO_MORE_DOCS, tags.nextDoc());
                assertEquals(1, leaf.getSortedSetDocValues("tags").advance(0));
                var numbers = leaf.getSortedNumericDocValues("values");
                assertFalse(numbers.advanceExact(0));
                assertEquals(0, numbers.docID());
                assertEquals(1, numbers.nextDoc());
                assertEquals(10, numbers.nextValue());
                assertEquals(11, numbers.nextValue());
                assertEquals(SortedSetDocValues.NO_MORE_DOCS, numbers.nextDoc());
                assertEquals(1, leaf.getSortedNumericDocValues("values").advance(0));
            }
        }
    }

    private record Row(String id, List<Long> ordinals, List<Long> numbers) {
    }

    private record View(List<String> ids, List<String> dictionary, List<Row> rows) {
    }

    private static View view(DirectoryReader reader, IndexOrdinalsFieldData field) throws Exception {
        var ids = new ArrayList<String>();
        var docIds = MultiDocValues.getSortedSetValues(reader, "id");
        for (var hit : new IndexSearcher(reader).search(new MatchAllDocsQuery(), 10).scoreDocs) {
            assertTrue(docIds.advanceExact(hit.doc));
            ids.add(docIds.lookupOrd(docIds.nextOrd()).utf8ToString());
        }

        var global = field.loadGlobal(reader);
        var rows = new ArrayList<Row>();
        List<String> dictionary = null;
        for (var context : reader.leaves()) {
            var tags = global.load(context).getOrdinalsValues();
            if (dictionary == null) dictionary = dictionary(tags);
            else assertEquals(dictionary, dictionary(tags));
            var localIds = context.reader().getSortedSetDocValues("id");
            var numbers = context.reader().getSortedNumericDocValues("values");
            for (int doc = 0; doc < context.reader().maxDoc(); doc++) {
                boolean present = tags.advanceExact(doc);
                assertEquals(present, numbers.advanceExact(doc));
                if (!present) continue;
                assertTrue(localIds.advanceExact(doc));
                String id = localIds.lookupOrd(localIds.nextOrd()).utf8ToString();
                var ords = new ArrayList<Long>();
                for (int i = 0, count = tags.docValueCount(); i < count; i++)
                    ords.add(tags.nextOrd());
                var numericValues = new ArrayList<Long>();
                for (int i = 0, count = numbers.docValueCount(); i < count; i++) {
                    numericValues.add(numbers.nextValue());
                }
                rows.add(new Row(id, ords, numericValues));
            }
        }
        return new View(ids, dictionary, rows);
    }

    @Test
    public void requestLocalGlobalOrdinalsMatchPhysicalIndices() throws Exception {
        assertTrue(SortedSetDocValues.class.desiredAssertionStatus());
        try (var dir = new ByteBuffersDirectory(); var refA = new ByteBuffersDirectory(); var refB = new ByteBuffersDirectory()) {
            seed(dir, null);
            seed(refA, "a");
            seed(refB, "b");
            try (
                var raw = DirectoryReader.open(dir);
                var a = project(raw, "a");
                var b = project(raw, "b");
                var secondLeafOnly = project(raw, "c");
                var empty = project(raw, "none");
                var physicalA = DirectoryReader.open(refA);
                var physicalB = DirectoryReader.open(refB)
            ) {
                assertEquals(2, raw.leaves().size());
                assertSame(a.getReaderCacheHelper(), b.getReaderCacheHelper());
                var builder = new SortedSetOrdinalsIndexFieldData.Builder("tags", CoreValuesSourceType.BYTES);
                var reference = builder.build(new IndexFieldDataCache.None(), new NoneCircuitBreakerService());
                var expectedA = view(physicalA, reference);
                var expectedB = view(physicalB, reference);
                // A and B share a physical cache key and a field-data instance, but their
                // ordinal maps must be private to their respective reader views.
                var nodeCache = mock(IndexFieldDataCache.class);
                var field = builder.build(nodeCache, new NoneCircuitBreakerService());
                var first = field.loadGlobal(a);
                assertNotSame(first.getOrdinalMap(), field.loadGlobal(b).getOrdinalMap());
                assertSame(first.getOrdinalMap(), field.loadGlobal(a).getOrdinalMap());
                assertEquals(List.of("a1", "a2"), expectedA.ids());
                assertEquals(List.of("b1", "b2"), expectedB.ids());
                assertEquals(List.of("blue", "green", "red"), expectedA.dictionary());
                assertEquals(List.of("amber", "brown", "green", "yellow"), expectedB.dictionary());
                assertEquals(expectedA, view(a, field));
                assertEquals(expectedB, view(b, field));
                assertEquals(
                    new View(List.of("c1"), List.of("orange"), List.of(new Row("c1", List.of(0L), List.of(50L, 51L)))),
                    view(secondLeafOnly, field)
                );
                assertEquals(new View(List.of(), List.of(), List.of()), view(empty, field));
                assertEquals(expectedA, view(a, field));
                verifyNoInteractions(nodeCache);
            }
        }
    }
}
