/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 *
 * Modifications Copyright OpenSearch Contributors. See
 * GitHub history for details.
 */

package org.opensearch.security.configuration;

import java.util.Map;
import java.util.Set;

import org.opensearch.index.query.BoolQueryBuilder;
import org.opensearch.index.query.QueryBuilder;
import org.opensearch.index.query.QueryBuilders;
import org.opensearch.index.query.TermsQueryBuilder;
import org.opensearch.security.privileges.DocumentAllowList;
import org.opensearch.security.privileges.dlsfls.DlsRestriction;
import org.opensearch.security.queries.QueryBuilderTraverser;

/** Builds the role filter and identifies the documents needed to rewrite its terms lookups. */
final class DlsFilterBuilder {
    private DlsFilterBuilder() {}

    record DlsFilter(BoolQueryBuilder query, DocumentAllowList lookupDocuments) {
    }

    /**
     * Returns null when no target index contributes a DLS query. Scoping depends on the original
     * request, which can cover more indices than the local targets supplied here.
     */
    static DlsFilter build(
        Map<String, DlsRestriction> restrictions,
        Set<String> indices,
        boolean requiresIndexScoping,
        String localClusterAlias
    ) {
        BoolQueryBuilder filter = QueryBuilders.boolQuery().minimumShouldMatch(1);
        DocumentAllowList lookupDocuments = new DocumentAllowList();
        boolean hasDlsQuery = false;

        for (String index : indices) {
            String scopedIndex = localClusterAlias == null ? index : localClusterAlias + ":" + index;
            DlsRestriction restriction = restrictions.get(index);
            if (restriction == null || restriction.isUnrestricted()) {
                // In a mixed search, unrestricted indices must also match a should clause.
                if (requiresIndexScoping) {
                    filter.should(QueryBuilders.termQuery("_index", scopedIndex));
                }
                continue;
            }

            for (var rule : restriction.getQueries()) {
                hasDlsQuery = true;
                QueryBuilder query = rule.getQueryBuilder();
                collectLookupDocuments(query, lookupDocuments);
                if (requiresIndexScoping) {
                    filter.should(QueryBuilders.boolQuery().must(QueryBuilders.termQuery("_index", scopedIndex)).must(query));
                } else {
                    filter.should(query);
                }
            }
        }
        return hasDlsQuery ? new DlsFilter(filter, lookupDocuments) : null;
    }

    private static void collectLookupDocuments(QueryBuilder query, DocumentAllowList documents) {
        for (QueryBuilder match : QueryBuilderTraverser.findAll(
            query,
            q -> q instanceof TermsQueryBuilder terms && terms.termsLookup() != null
        )) {
            var lookup = ((TermsQueryBuilder) match).termsLookup();
            // Query-based lookups have no fixed document ID.
            documents.add(lookup.index(), lookup.id() == null ? DocumentAllowList.ANY_DOCUMENT_ID : lookup.id());
        }
    }
}
