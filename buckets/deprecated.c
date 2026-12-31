/* ====================================================================
 *    Licensed to the Apache Software Foundation (ASF) under one
 *    or more contributor license agreements.  See the NOTICE file
 *    distributed with this work for additional information
 *    regarding copyright ownership.  The ASF licenses this file
 *    to you under the Apache License, Version 2.0 (the
 *    "License"); you may not use this file except in compliance
 *    with the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *    Unless required by applicable law or agreed to in writing,
 *    software distributed under the License is distributed on an
 *    "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 *    KIND, either express or implied.  See the License for the
 *    specific language governing permissions and limitations
 *    under the License.
 * ====================================================================
 */

#include <apr_hash.h>
#include <apr_strings.h>

#define SERF_DEPRECATED  /* Suppress deprecation warnings in this file. */
#include "serf_bucket_types.h"


const char *serf_ssl_cert_export(
    const serf_ssl_certificate_t *cert,
    apr_pool_t *pool)
{
    return serf_ssl_cert_export2(cert, pool, pool);
}


/* Creates a hash_table with keys (E, CN, OU, O, L, ST and C). Any NUL bytes in
   these fields in the certificate will be escaped as \00.

   NOTE: This function will only store the FIRST instance of a NID into the
         hash table. Other instances will be ignored. In other words,
         serf_ssl_cert_issuer() and serf_ssl_cert_subject() return incomplete
         data. This is why they are deprecated.
*/
static apr_hash_t *
convert_dn_to_table(const serf_ssl_cert_dn_t *dn, apr_pool_t *pool)
{
    apr_hash_t *result = apr_hash_make(pool);

    if (dn->common_name)
        apr_hash_set(result, "CN", APR_HASH_KEY_STRING,
                     apr_pstrdup(pool, dn->common_name));
    if (dn->email)
        apr_hash_set(result, "E", APR_HASH_KEY_STRING,
                     apr_pstrdup(pool, dn->email));
    if (dn->organizational_unit)
        apr_hash_set(result, "OU", APR_HASH_KEY_STRING,
                     apr_pstrdup(pool, dn->organizational_unit));
    if (dn->organization)
        apr_hash_set(result, "O", APR_HASH_KEY_STRING,
                     apr_pstrdup(pool, dn->organization));
    if (dn->locality)
        apr_hash_set(result, "L", APR_HASH_KEY_STRING,
                     apr_pstrdup(pool, dn->locality));
    if (dn->state_or_province)
        apr_hash_set(result, "ST", APR_HASH_KEY_STRING,
                     apr_pstrdup(pool, dn->state_or_province));
    if (dn->country)
        apr_hash_set(result, "C", APR_HASH_KEY_STRING,
                     apr_pstrdup(pool, dn->country));

    return result;
}


apr_hash_t *serf_ssl_cert_issuer(
    const serf_ssl_certificate_t *cert,
    apr_pool_t *pool)
{
    const serf_ssl_cert_dn_t *issuer = serf_ssl_cert_issuer_dn(cert, pool, pool);

    if (!issuer)
        return NULL;

    return convert_dn_to_table(issuer, pool);
}


apr_hash_t *serf_ssl_cert_subject(
    const serf_ssl_certificate_t *cert,
    apr_pool_t *pool)
{
    const serf_ssl_cert_dn_t *subject = serf_ssl_cert_subject_dn(cert, pool, pool);

    if (!subject)
        return NULL;

    return convert_dn_to_table(subject, pool);
}
