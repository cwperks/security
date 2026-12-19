/*
 * Copyright OpenSearch Contributors
 * SPDX-License-Identifier: Apache-2.0
 */
package org.opensearch.security.configuration;

import java.io.IOException;

import org.apache.lucene.index.DirectoryReader;
import org.apache.lucene.index.FilterDirectoryReader;
import org.apache.lucene.index.FilterLeafReader;
import org.apache.lucene.index.LeafReader;
import org.apache.lucene.index.LeafReaderContext;
import org.apache.lucene.util.Bits;

import org.opensearch.search.aggregations.bucket.terms.LiveDocsBucketScope;

/** Lazily supplies policy matches to collectors that need to discover empty buckets. */
final class LiveBucketReader extends FilterDirectoryReader implements LiveDocsBucketScope {
    private final DlsFlsFilterLeafReader.DlsFlsDirectoryReader restricted;
    private final Bits[] matches;

    LiveBucketReader(DlsFlsFilterLeafReader.DlsFlsDirectoryReader restricted) throws IOException {
        super(restricted, new SubReaderWrapper() {
            @Override
            public LeafReader wrap(LeafReader leaf) {
                return leaf;
            }
        });
        this.restricted = restricted;
        matches = new Bits[leaves().size()];
    }

    @Override
    public Bits bucketDocs(LeafReaderContext leaf) throws IOException {
        // The searcher can add wrappers (e.g. cancellation) outside this view.
        LeafReader expected = leaves().get(leaf.ord).reader();
        LeafReader reader = leaf.reader();
        while (reader != expected && reader instanceof FilterLeafReader wrapper) {
            reader = wrapper.getDelegate();
        }
        if (reader != expected) {
            throw new IllegalStateException("Bucket leaf does not belong to the DLS reader");
        }
        synchronized (matches) {
            if (matches[leaf.ord] == null) {
                matches[leaf.ord] = restricted.bucketDocs(leaf.ord);
            }
            return matches[leaf.ord];
        }
    }

    @Override
    protected DirectoryReader doWrapDirectoryReader(DirectoryReader reader) {
        throw new UnsupportedOperationException("Search-scoped reader");
    }

    @Override
    public CacheHelper getReaderCacheHelper() {
        return in.getReaderCacheHelper();
    }
}
