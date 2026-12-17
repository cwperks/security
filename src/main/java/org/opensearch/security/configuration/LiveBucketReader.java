/*
 * Copyright OpenSearch Contributors
 * SPDX-License-Identifier: Apache-2.0
 */
package org.opensearch.security.configuration;

import java.io.IOException;

import org.apache.lucene.index.DirectoryReader;
import org.apache.lucene.index.FilterDirectoryReader;
import org.apache.lucene.index.LeafReader;

import org.opensearch.search.aggregations.bucket.terms.LiveDocsBucketScope;

/** Only wrap a reader that has already installed the DLS live documents on every leaf. */
final class LiveBucketReader extends FilterDirectoryReader implements LiveDocsBucketScope {
    LiveBucketReader(DirectoryReader restricted) throws IOException {
        super(restricted, new SubReaderWrapper() {
            @Override
            public LeafReader wrap(LeafReader leaf) {
                return leaf;
            }
        });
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
