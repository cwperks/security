/*
 * Copyright OpenSearch Contributors
 * SPDX-License-Identifier: Apache-2.0
 */
package org.opensearch.security.configuration;

import java.io.IOException;
import java.util.Arrays;

import org.apache.lucene.index.FilterLeafReader.FilterTerms;
import org.apache.lucene.index.FilterLeafReader.FilterTermsEnum;
import org.apache.lucene.index.IndexReader;
import org.apache.lucene.index.PostingsEnum;
import org.apache.lucene.index.TermState;
import org.apache.lucene.index.Terms;
import org.apache.lucene.index.TermsEnum;
import org.apache.lucene.search.ConjunctionUtils;
import org.apache.lucene.search.DocIdSetIterator;
import org.apache.lucene.util.BitSetIterator;
import org.apache.lucene.util.BytesRef;
import org.apache.lucene.util.FixedBitSet;
import org.apache.lucene.util.IOBooleanSupplier;

/** A request-local term dictionary over one leaf's DLS live documents. */
final class VisibleTerms extends FilterTerms {
    private final FixedBitSet visible;
    private final int count;
    private final VisibleFieldStatsCache cache;
    private final IndexReader.CacheHelper reader;
    private final String field;
    private Stats stats;

    record Stats(long size, int documents, long sumDocFreq, long sumTotalTermFreq) {
    }

    VisibleTerms(Terms terms, FixedBitSet visible, int count, VisibleFieldStatsCache cache, IndexReader.CacheHelper reader, String field) {
        super(terms);
        this.visible = visible;
        this.count = count;
        this.cache = cache;
        this.reader = reader;
        this.field = field;
    }

    @Override
    public TermsEnum iterator() throws IOException {
        return new VisibleEnum(in.iterator());
    }

    private synchronized Stats stats() throws IOException {
        if (stats == null) {
            stats = cache.get(reader, field, visible, this::scan);
        }
        return stats;
    }

    private Stats scan() throws IOException {
        FixedBitSet docs = new FixedBitSet(visible.length());
        long size = 0, df = 0, ttf = 0;
        VisibleEnum terms = new VisibleEnum(in.iterator());
        while (terms.advanceToVisibleTerm(docs)) {
            size++;
            df += terms.docFreq();
            ttf += terms.totalTermFreq();
        }
        return new Stats(size, docs.cardinality(), df, ttf);
    }

    @Override
    public int getDocCount() throws IOException {
        return stats().documents();
    }

    @Override
    public long getSumDocFreq() throws IOException {
        return stats().sumDocFreq();
    }

    @Override
    public long getSumTotalTermFreq() throws IOException {
        return stats().sumTotalTermFreq();
    }

    @Override
    public long size() throws IOException {
        return stats().size();
    }

    @Override
    public Object getStats() throws IOException {
        return stats();
    }

    private final class VisibleEnum extends FilterTermsEnum {
        private int df;
        private long ttf;
        private PostingsEnum postings;

        VisibleEnum(TermsEnum terms) {
            super(terms);
        }

        // Use a private cursor for counting. Lucene still reads positions, impacts and postings
        // from the codec and applies liveDocs when collecting matches.
        private boolean measure(FixedBitSet docs) throws IOException {
            df = 0;
            ttf = 0;
            postings = in.postings(postings, PostingsEnum.FREQS);
            // Most terms in a large vocabulary have short posting lists. Test those docs
            // directly instead of constructing a conjunction for every term.
            if (postings.cost() <= count) {
                for (int doc = postings.nextDoc(); doc != DocIdSetIterator.NO_MORE_DOCS; doc = postings.nextDoc()) {
                    if (visible.get(doc)) collect(doc, docs);
                }
            } else {
                // Let Lucene skip long stretches of postings when the visible set is smaller.
                DocIdSetIterator intersection = ConjunctionUtils.intersectIterators(
                    Arrays.asList(new BitSetIterator(visible, count), postings)
                );
                for (int doc = intersection.nextDoc(); doc != DocIdSetIterator.NO_MORE_DOCS; doc = intersection.nextDoc()) {
                    collect(doc, docs);
                }
            }
            return df > 0;
        }

        private void collect(int doc, FixedBitSet docs) throws IOException {
            df++;
            ttf += postings.freq();
            if (docs != null) docs.set(doc);
        }

        private boolean advanceToVisibleTerm(FixedBitSet docs) throws IOException {
            while (in.next() != null) {
                if (measure(docs)) return true;
            }
            return false;
        }

        @Override
        public BytesRef next() throws IOException {
            return advanceToVisibleTerm(null) ? in.term() : null;
        }

        @Override
        public SeekStatus seekCeil(BytesRef term) throws IOException {
            SeekStatus status = in.seekCeil(term);
            if (status == SeekStatus.END || measure(null)) return status;
            return next() == null ? SeekStatus.END : SeekStatus.NOT_FOUND;
        }

        @Override
        public boolean seekExact(BytesRef term) throws IOException {
            return in.seekExact(term) && measure(null);
        }

        @Override
        public IOBooleanSupplier prepareSeekExact(BytesRef term) throws IOException {
            IOBooleanSupplier seek = in.prepareSeekExact(term);
            return seek == null ? null : () -> seek.get() && measure(null);
        }

        @Override
        public void seekExact(BytesRef term, TermState state) throws IOException {
            in.seekExact(term, state);
            if (!measure(null)) throw new IllegalArgumentException("Term state is outside the visible subset");
        }

        @Override
        public int docFreq() {
            return df;
        }

        @Override
        public long totalTermFreq() {
            return ttf;
        }

        @Override
        public long ord() {
            throw new UnsupportedOperationException();
        }

        @Override
        public void seekExact(long ord) {
            throw new UnsupportedOperationException();
        }
    }
}
