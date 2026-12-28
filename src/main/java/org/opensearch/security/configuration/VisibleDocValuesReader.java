/*
 * Copyright OpenSearch Contributors
 * SPDX-License-Identifier: Apache-2.0
 */
package org.opensearch.security.configuration;

import java.io.IOException;
import java.util.Arrays;
import java.util.TreeSet;

import org.apache.lucene.index.DirectoryReader;
import org.apache.lucene.index.FilterDirectoryReader;
import org.apache.lucene.index.FilterLeafReader;
import org.apache.lucene.index.FilterSortedNumericDocValues;
import org.apache.lucene.index.LeafReader;
import org.apache.lucene.index.SortedNumericDocValues;
import org.apache.lucene.index.SortedSetDocValues;
import org.apache.lucene.util.Bits;
import org.apache.lucene.util.BytesRef;

import org.opensearch.index.fielddata.plain.ReaderLocalOrdinalsDirectoryReader;

/** Experimental projection of sorted-set and sorted-numeric fields from an already restricted reader. */
final class VisibleDocValuesReader extends FilterLeafReader {
    private final Bits live;

    static DirectoryReader wrap(DirectoryReader restricted) throws IOException {
        return new ReaderLocalOrdinalsDirectoryReader(restricted, new FilterDirectoryReader.SubReaderWrapper() {
            @Override
            public LeafReader wrap(LeafReader leaf) {
                return new VisibleDocValuesReader(leaf);
            }
        }) {
            @Override
            protected DirectoryReader doWrapDirectoryReader(DirectoryReader reader) {
                throw new UnsupportedOperationException("Search-scoped view");
            }

            @Override
            public CacheHelper getReaderCacheHelper() {
                return in.getReaderCacheHelper();
            }
        };
    }

    private VisibleDocValuesReader(LeafReader restricted) {
        super(restricted);
        live = restricted.getLiveDocs();
    }

    @Override
    public CacheHelper getCoreCacheHelper() {
        return null;
    }

    @Override
    public CacheHelper getReaderCacheHelper() {
        return null;
    }

    @Override
    public SortedNumericDocValues getSortedNumericDocValues(String field) throws IOException {
        var values = in.getSortedNumericDocValues(field);
        if (values == null || live == null) return values;
        return new FilterSortedNumericDocValues(values) {
            @Override
            public boolean advanceExact(int target) throws IOException {
                // Even on a miss Lucene requires docID() to report target.
                return in.advanceExact(target) && live.get(target);
            }

            @Override
            public int nextDoc() throws IOException {
                return skipHidden(in.nextDoc());
            }

            @Override
            public int advance(int target) throws IOException {
                return skipHidden(in.advance(target));
            }

            private int skipHidden(int doc) throws IOException {
                while (doc != NO_MORE_DOCS && !live.get(doc))
                    doc = in.nextDoc();
                return doc;
            }
        };
    }

    @Override
    public SortedSetDocValues getSortedSetDocValues(String field) throws IOException {
        var scan = in.getSortedSetDocValues(field);
        if (scan == null || live == null) return scan;
        // Preserve the codec's sorted order, but remove gaps in the visible ordinal space.
        var ordinals = new TreeSet<Long>();
        for (int doc = scan.nextDoc(); doc != SortedSetDocValues.NO_MORE_DOCS; doc = scan.nextDoc()) {
            if (!live.get(doc)) continue;
            int count = scan.docValueCount();
            for (int i = 0; i < count; i++)
                ordinals.add(scan.nextOrd());
        }
        long[] physical = ordinals.stream().mapToLong(Long::longValue).toArray();
        var values = in.getSortedSetDocValues(field);
        // Inherit lookupTerm, termsEnum and intersect from SortedSetDocValues so they
        // all see the same dictionary as lookupOrd, including insertion points.
        return new SortedSetDocValues() {
            @Override
            public boolean advanceExact(int target) throws IOException {
                return values.advanceExact(target) && live.get(target);
            }

            @Override
            public int nextDoc() throws IOException {
                return skipHidden(values.nextDoc());
            }

            @Override
            public int advance(int target) throws IOException {
                return skipHidden(values.advance(target));
            }

            private int skipHidden(int doc) throws IOException {
                while (doc != NO_MORE_DOCS && !live.get(doc))
                    doc = values.nextDoc();
                return doc;
            }

            @Override
            public int docID() {
                return values.docID();
            }

            @Override
            public long cost() {
                return values.cost();
            }

            @Override
            public long getValueCount() {
                return physical.length;
            }

            @Override
            public int docValueCount() {
                return values.docValueCount();
            }

            @Override
            public long nextOrd() throws IOException {
                int ordinal = Arrays.binarySearch(physical, values.nextOrd());
                if (ordinal < 0) throw new IllegalStateException("Missing visible ordinal");
                return ordinal;
            }

            @Override
            public BytesRef lookupOrd(long ord) throws IOException {
                return values.lookupOrd(physical[Math.toIntExact(ord)]);
            }
        };
    }
}
