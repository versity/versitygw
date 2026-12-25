// Copyright 2023 Versity Software
// This file is licensed under the Apache License, Version 2.0
// (the "License"); you may not use this file except in compliance
// with the License.  You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing,
// software distributed under the License is distributed on an
// "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
// KIND, either express or implied.  See the License for the
// specific language governing permissions and limitations
// under the License.

package integration

func TestAuthentication(ts *TestState) {
	ts.Run(Authentication_invalid_auth_header)
	ts.Run(Authentication_unsupported_signature_version)
	ts.Run(Authentication_missing_components)
	ts.Run(Authentication_malformed_component)
	ts.Run(Authentication_missing_credentials)
	ts.Run(Authentication_missing_signedheaders)
	ts.Run(Authentication_missing_signature)
	ts.Run(Authentication_malformed_credential)
	ts.Run(Authentication_credentials_invalid_terminal)
	ts.Run(Authentication_credentials_incorrect_service)
	ts.Run(Authentication_credentials_incorrect_region)
	ts.Run(Authentication_credentials_incorrect_region_head)
	ts.Run(Authentication_credentials_invalid_date)
	ts.Run(Authentication_credentials_future_date)
	ts.Run(Authentication_credentials_past_date)
	ts.Run(Authentication_credentials_non_existing_access_key)
	//TODO: handle the case with signed headers
	ts.Run(Authentication_missing_date_header)
	ts.Run(Authentication_invalid_date_header)
	ts.Run(Authentication_date_mismatch)
	ts.Run(Authentication_incorrect_payload_hash)
	ts.Run(Authentication_invalid_sha256_payload_hash)
	ts.Run(Authentication_unsigned_required_header)
	ts.Run(Authentication_unsigned_non_required_header)
	ts.Run(Authentication_signature_error_incorrect_secret_key)
	ts.Run(Authentication_sigv2_not_supported)
	ts.Run(Authentication_with_expect_header)
	ts.Run(Authentication_absolute_form_request_target)
	ts.Run(Authentication_absolute_form_another_bucket_host)
	ts.Run(Authentication_origin_form_another_bucket_host)
	ts.Run(Authentication_path_style_extra_leading_slash)
}

func TestPresignedAuthentication(ts *TestState) {
	ts.Run(PresignedAuth_security_token_with_permanent_credentials)
	ts.Run(PresignedAuth_unsupported_algorithm)
	ts.Run(PresignedAuth_ECDSA_not_supported)
	ts.Run(PresignedAuth_missing_signature_query_param)
	ts.Run(PresignedAuth_missing_credentials_query_param)
	ts.Run(PresignedAuth_malformed_creds_invalid_parts)
	ts.Run(PresignedAuth_creds_invalid_terminal)
	ts.Run(PresignedAuth_creds_incorrect_service)
	ts.Run(PresignedAuth_creds_incorrect_region)
	ts.Run(PresignedAuth_creds_invalid_date)
	ts.Run(PresignedAuth_missing_date_query)
	ts.Run(PresignedAuth_dates_mismatch)
	ts.Run(PresignedAuth_non_existing_access_key_id)
	ts.Run(PresignedAuth_missing_signed_headers_query_param)
	ts.Run(PresignedAuth_unsigned_required_header)
	ts.Run(PresignedAuth_unsigned_non_required_header)
	ts.Run(PresignedAuth_missing_expiration_query_param)
	ts.Run(PresignedAuth_invalid_expiration_query_param)
	ts.Run(PresignedAuth_negative_expiration_query_param)
	ts.Run(PresignedAuth_exceeding_expiration_query_param)
	ts.Run(PresignedAuth_expired_request)
	ts.Run(PresignedAuth_not_yet_valid_request)
	ts.Run(PresignedAuth_incorrect_secret_key)
	ts.Run(PresignedAuth_sigv2_not_supported)
	ts.Run(PresignedAuth_PutObject_success)
	ts.Run(PresignedAuth_PutObject_strips_aws_chunked_content_encoding)
	ts.Run(PresignedAuth_CopyObject_strips_aws_chunked_content_encoding)
	ts.Run(PresignedAuth_CreateMultipartUpload_strips_aws_chunked_content_encoding)
	ts.Run(PresignedAuth_Put_GetObject_with_data)
	if ts.conf.sseEnabled {
		ts.Run(PresignedAuth_Put_GetObject_sse)
	}
	if !ts.conf.azureTests {
		ts.Run(PresignedAuth_Put_GetObject_with_UTF8_chars)
	}
	ts.Run(PresignedAuth_UploadPart)
	ts.Run(PresignedAuth_PutObject_multipart_form_data_body)
	ts.Run(PresignedAuth_absolute_form_request_target)
	ts.Run(PresignedAuth_absolute_form_another_bucket_host)
	ts.Run(PresignedAuth_absolute_form_another_host)
	ts.Run(PresignedAuth_absolute_form_userinfo_host)
	ts.Run(PresignedAuth_userinfo_host_header)
	ts.Run(PresignedAuth_absolute_form_empty_host)
	ts.Run(PresignedAuth_absolute_form_non_http_scheme)
	ts.Run(PresignedAuth_origin_form_another_bucket_host)
}

func TestCreateBucket(ts *TestState) {
	ts.Run(CreateBucket_invalid_bucket_name)
	ts.Run(CreateBucket_existing_bucket)
	ts.Run(CreateBucket_owned_by_you)
	ts.Run(CreateBucket_invalid_ownership)
	ts.Run(CreateBucket_ownership_with_acl)
	ts.Run(CreateBucket_as_user)
	ts.Run(CreateBucket_default_acl)
	ts.Run(CreateBucket_non_default_acl)
	ts.Run(CreateBucket_private_canned_acl)
	ts.Run(CreateBucket_private_canned_acl_bucket_owner_enforced_ownership)
	ts.Run(CreateBucket_success)
	ts.Run(CreateBucket_default_object_lock)
	ts.Run(CreateBucket_invalid_location_constraint)
	ts.Run(CreateBucket_long_tags)
	ts.Run(CreateBucket_invalid_tags)
	ts.Run(CreateBucket_duplicate_keys)
	ts.Run(CreateBucket_tag_count_limit)
	ts.Run(CreateBucket_invalid_canned_acl)
	ts.Run(CreateBucket_body_size_limit)
}

func TestHeadBucket(ts *TestState) {
	ts.Run(HeadBucket_non_existing_bucket)
	ts.Run(HeadBucket_success)
}

func TestListBuckets(ts *TestState) {
	ts.Sync(ListBuckets_as_user)
	ts.Sync(ListBuckets_as_admin)
	ts.Sync(ListBuckets_with_prefix)
	ts.Sync(ListBuckets_invalid_max_buckets)
	ts.Sync(ListBuckets_invalid_bucket_region)
	ts.Sync(ListBuckets_bucket_region)
	ts.Sync(ListBuckets_truncated)
	ts.Sync(ListBuckets_success)
	ts.Sync(ListBuckets_empty_success)
}

func TestDeleteBucket(ts *TestState) {
	ts.Run(DeleteBucket_non_existing_bucket)
	ts.Run(DeleteBucket_non_empty_bucket)
	ts.Run(DeleteBucket_success_status_code)
	ts.Run(DeleteBucket_incorrect_expected_bucket_owner)
}

func TestPutBucketOwnershipControls(ts *TestState) {
	ts.Run(PutBucketOwnershipControls_non_existing_bucket)
	ts.Run(PutBucketOwnershipControls_multiple_rules)
	ts.Run(PutBucketOwnershipControls_invalid_ownership)
	ts.Run(PutBucketOwnershipControls_empty_rules)
	ts.Run(PutBucketOwnershipControls_success)
	ts.Run(PutBucketOwnershipControls_body_size_limit)
}

func TestGetBucketOwnershipControls(ts *TestState) {
	ts.Run(GetBucketOwnershipControls_non_existing_bucket)
	ts.Run(GetBucketOwnershipControls_default_ownership)
	ts.Run(GetBucketOwnershipControls_success)
}

func TestDeleteBucketOwnershipControls(ts *TestState) {
	ts.Run(DeleteBucketOwnershipControls_non_existing_bucket)
	ts.Run(DeleteBucketOwnershipControls_success)
}

func TestPutBucketTagging(ts *TestState) {
	ts.Run(PutBucketTagging_non_existing_bucket)
	ts.Run(PutBucketTagging_long_tags)
	ts.Run(PutBucketTagging_invalid_tags)
	ts.Run(PutBucketTagging_duplicate_keys)
	ts.Run(PutBucketTagging_tag_count_limit)
	ts.Run(PutBucketTagging_invalid_tag_error_fields)
	ts.Run(PutBucketTagging_multibyte_tags)
	ts.Run(PutBucketTagging_success)
	ts.Run(PutBucketTagging_success_status)
	ts.Run(PutBucketTagging_body_size_limit)
}

func TestGetBucketTagging(ts *TestState) {
	ts.Run(GetBucketTagging_non_existing_bucket)
	ts.Run(GetBucketTagging_unset_tags)
	ts.Run(GetBucketTagging_success)
}

func TestDeleteBucketTagging(ts *TestState) {
	ts.Run(DeleteBucketTagging_non_existing_object)
	ts.Run(DeleteBucketTagging_success_status)
	ts.Run(DeleteBucketTagging_success)
}

func TestGetBucketLocation(ts *TestState) {
	ts.Run(GetBucketLocation_success)
	ts.Run(GetBucketLocation_non_exist)
	ts.Run(GetBucketLocation_no_access)
}

func TestPutObject(ts *TestState) {
	ts.Run(PutObject_non_existing_bucket)
	ts.Run(PutObject_special_chars)
	ts.Run(PutObject_aborted_plain_body)
	ts.Run(PutObject_plain_body_with_decoded_length)
	ts.Run(PutObject_plain_stores_aws_chunked_content_encoding)
	ts.Run(PutObject_unsigned_payload_with_aws_chunked_content_encoding)
	ts.Run(PutObject_tagging)
	ts.Run(PutObject_tagging_invalid_argument_value)
	ts.Run(PutObject_missing_object_lock_retention_config)
	ts.Run(PutObject_with_object_lock)
	ts.Run(PutObject_missing_bucket_lock)
	ts.Run(PutObject_invalid_legal_hold)
	ts.Run(PutObject_invalid_object_lock_mode)
	ts.Run(PutObject_object_lock_checksum_required)
	ts.Run(PutObject_default_retention_checksum_required)
	ts.Run(PutObject_past_retain_until_date)
	ts.Run(PutObject_object_lock_headers_validation)
	ts.Run(PutObject_invalid_retain_until_date)
	ts.Run(PutObject_conditional_writes)
	ts.Run(PutObject_should_combine_metadata)
	ts.Run(PutObject_md5)
	//TODO: remove the condition after implementing checksums in azure
	if !ts.conf.azureTests {
		ts.Run(PutObject_checksum_algorithm_and_header_mismatch)
		ts.Run(PutObject_multiple_checksum_headers)
		ts.Run(PutObject_invalid_checksum_header)
		ts.Run(PutObject_incorrect_checksums)
		ts.Run(PutObject_default_checksum)
		ts.Run(PutObject_dir_object_default_checksum)
		ts.Run(PutObject_checksums_success)
		ts.Run(PutObject_dir_object_checksums_success)
		// azure applies some encoding mechanisms.
		ts.Run(PutObject_false_negative_object_names)
		// azure doesn't support these metadata characters
		ts.Run(PutObject_with_metadata)
	}
	ts.Run(PutObject_success)
	if ts.conf.tlsStatus {
		ts.Run(PutObject_sse_c_invalid_headers)
	}
	ts.Run(PutObject_default_content_type)
	ts.Run(PutObject_multipart_form_data_body)
	ts.Run(PutObject_overwrite_resets_attributes)
	ts.Run(PutObject_overwrite_multipart_object)
	ts.Run(PutObject_dir_object_overwrite_resets_attributes)
	if !ts.conf.versioningEnabled && !ts.conf.windowsTests {
		ts.Run(PutObject_racey_success)
	}
	ts.Run(PutObject_invalid_credentials)
	ts.Run(PutObject_invalid_object_names)
	// posix can't store keys holding dot segments or empty segments, see
	// PutObject_dot_segment_key and PutObject_empty_segment_key
	if ts.conf.azureTests {
		ts.Run(PutObject_dot_segment_object_names)
		ts.Run(PutObject_empty_segment_object_names)
	}
	ts.Run(PutObject_object_acl_not_supported)
	ts.Run(PutObject_long_metadata)
	ts.Run(PutObject_invalid_website_redirect_location)
	ts.Run(PutObject_sse_invalid_headers)
	if ts.conf.sseEnabled {
		ts.Run(PutObject_sse)
		ts.Run(PutObject_sse_bucket_default)
		ts.Run(PutObject_sse_kms_context)
		ts.Run(PutObject_sse_policy_conditions)
		ts.Run(PutObject_sse_policy_condition_allow)
		ts.Run(PutObject_sse_checksums)
	} else {
		ts.Run(PutObject_unsupported_sse_not_implemented)
	}
	if ts.conf.sseKMSEnabled() {
		ts.Run(PutObject_sse_kms_bucket_default)
	}
	if ts.conf.sseCEnabled() {
		ts.Run(PutObject_sse_c_blocked)
	}
}

func TestHeadObject(ts *TestState) {
	ts.Run(HeadObject_non_existing_object)
	ts.Run(HeadObject_invalid_part_number)
	ts.Run(HeadObject_directory_object_noslash)
	ts.Run(HeadObject_non_existing_dir_object)
	ts.Run(HeadObject_incidental_dir_object)
	ts.Run(HeadObject_invalid_parent_dir)
	ts.Run(HeadObject_with_range)
	ts.Run(HeadObject_by_range_resp_status)
	ts.Run(HeadObject_zero_len_with_range)
	ts.Run(HeadObject_dir_with_range)
	ts.Run(HeadObject_conditional_reads)
	ts.Run(HeadObject_conditional_reads_date_formats)
	ts.Run(HeadObject_not_modified_headers)
	//TODO: remove the condition after implementing checksums in azure
	if !ts.conf.azureTests {
		ts.Run(HeadObject_not_enabled_checksum_mode)
		ts.Run(HeadObject_checksums)
		ts.Run(HeadObject_ranged_with_checksum_mode)
	}
	ts.Run(HeadObject_success)
	if ts.conf.tlsStatus {
		ts.Run(HeadObject_sse_c_invalid_headers)
	}
	ts.Run(HeadObject_overrides_success)
	ts.Run(HeadObject_overrides_presign_success)
	ts.Run(HeadObject_overrides_fail_public)
	ts.Run(HeadObject_range_and_part_number)
	ts.Run(HeadObject_mp_part_number_exceeds_parts_count)
	ts.Run(HeadObject_mp_part_number_success)
	ts.Run(HeadObject_mp_part_number_resp_status)
	ts.Run(HeadObject_non_mp_part_number_1_success)
	ts.Run(HeadObject_empty_object_part_number_1)
	ts.Run(HeadObject_empty_version_id)
	ts.Run(HeadObject_sse_unsupported_headers)
	if ts.conf.sseCEnabled() {
		ts.Run(HeadObject_sse_c_invalid_keys)
	}
}

func TestGetObjectAttributes(ts *TestState) {
	ts.Run(GetObjectAttributes_non_existing_bucket)
	ts.Run(GetObjectAttributes_non_existing_object)
	ts.Run(GetObjectAttributes_invalid_attrs)
	ts.Run(GetObjectAttributes_invalid_parent)
	ts.Run(GetObjectAttributes_invalid_single_attribute)
	ts.Run(GetObjectAttributes_empty_attrs)
	ts.Run(GetObjectAttributes_existing_object)
	//TODO: remove the condition after implementing checksums in azure
	if !ts.conf.azureTests {
		ts.Run(GetObjectAttributes_checksums)
	}
	ts.Run(GetObjectAttributes_multipart_parts_count)
	ts.Run(GetObjectAttributes_empty_version_id)
	ts.Run(GetObjectAttributes_sse_unsupported_headers)
	if ts.conf.sseEnabled {
		ts.Run(GetObjectAttributes_sse)
	}
	if ts.conf.sseCEnabled() {
		ts.Run(GetObjectAttributes_sse_c_invalid_keys)
	}
}

func TestGetObject(ts *TestState) {
	ts.Run(GetObject_non_existing_key)
	ts.Run(GetObject_directory_object_noslash)
	ts.Run(GetObject_with_range)
	ts.Run(GetObject_zero_len_with_range)
	ts.Run(GetObject_dir_with_range)
	ts.Run(GetObject_invalid_parent)
	ts.Sync(GetObject_large_object)
	ts.Run(GetObject_conditional_reads)
	ts.Run(GetObject_conditional_reads_repeated_header_lines)
	ts.Run(GetObject_conditional_reads_date_formats)
	ts.Run(GetObject_not_modified_headers)
	//TODO: remove the condition after implementing checksums in azure
	if !ts.conf.azureTests {
		ts.Run(GetObject_not_enabled_checksum_mode)
		ts.Run(GetObject_checksums)
		ts.Run(GetObject_dir_object_checksum)
		ts.Run(GetObject_ranged_with_checksum_mode)
	}
	ts.Run(GetObject_success)
	ts.Run(GetObject_directory_success)
	ts.Run(GetObject_by_range_resp_status)
	ts.Run(GetObject_non_existing_dir_object)
	ts.Run(GetObject_incidental_dir_object)
	ts.Run(GetObject_overrides_success)
	ts.Run(GetObject_overrides_presign_success)
	ts.Run(GetObject_overrides_fail_public)
	ts.Run(GetObject_invalid_part_number)
	ts.Run(GetObject_range_and_part_number)
	ts.Run(GetObject_mp_part_number_exceeds_parts_count)
	ts.Run(GetObject_mp_part_number_success)
	ts.Run(GetObject_mp_part_number_resp_status)
	ts.Run(GetObject_non_mp_part_number_1_success)
	ts.Run(GetObject_empty_object_part_number_1)
	ts.Run(GetObject_empty_version_id)
	ts.Run(GetObject_sse_unsupported_headers)
	if ts.conf.sseCEnabled() {
		ts.Run(GetObject_sse_c_invalid_keys)
		ts.Run(GetObject_sse_c_conditions)
	}
}

func TestListObjects(ts *TestState) {
	ts.Run(ListObjects_non_existing_bucket)
	ts.Run(ListObjects_with_prefix)
	ts.Run(ListObjects_truncated)
	ts.Run(ListObjects_truncated_with_delimiter)
	ts.Run(ListObjects_paginated)
	ts.Run(ListObjects_invalid_max_keys)
	ts.Run(ListObjects_start_after)
	ts.Run(ListObjects_max_keys_0)
	ts.Run(ListObjects_exceeding_max_keys)
	ts.Run(ListObjects_delimiter)
	ts.Run(ListObjects_max_keys_none)
	ts.Run(ListObjects_marker_not_from_obj_list)
	ts.Run(ListObjects_list_all_objs)
	ts.Run(ListObjects_nested_dir_file_objs)
	ts.Run(ListObjects_check_owner)
	ts.Run(ListObjects_non_truncated_common_prefixes)
	ts.Run(ListObjects_should_not_list_pending_mps)
	ts.Run(ListObjects_mp_masking_with_marker)
	ts.Run(ListObjects_mp_masking_truncation)
	ts.Run(ListObjects_mp_masking_delimiter)
	ts.Run(ListObjects_url_encoding)
	//TODO: remove the condition after implementing checksums in azure
	if !ts.conf.azureTests {
		ts.Run(ListObjects_with_checksum)
	}
	if ts.conf.sseEnabled {
		ts.Run(ListObjects_sse)
	}
}

func TestListObjectsV2(ts *TestState) {
	ts.Run(ListObjectsV2_start_after)
	ts.Run(ListObjectsV2_both_start_after_and_continuation_token)
	ts.Run(ListObjectsV2_start_after_not_in_list)
	ts.Run(ListObjectsV2_start_after_empty_result)
	ts.Run(ListObjectsV2_start_after_continuation_token)
	ts.Run(ListObjectsV2_both_delimiter_and_prefix)
	ts.Run(ListObjectsV2_single_dir_object_with_delim_and_prefix)
	ts.Run(ListObjectsV2_truncated_common_prefixes)
	ts.Run(ListObjectsV2_all_objs_max_keys)
	ts.Run(ListObjectsV2_max_keys_0)
	ts.Run(ListObjectsV2_exceeding_max_keys)
	ts.Run(ListObjectsV2_list_all_objs)
	ts.Run(ListObjectsV2_full_pagination)
	ts.Run(ListObjectsV2_pagination_with_delimiter)
	ts.Run(ListObjectsV2_url_encoding)
	ts.Run(ListObjectsV2_with_owner)
	ts.Run(ListObjectsV2_non_truncated_common_prefixes)
	//TODO: remove the condition after implementing checksums in azure
	if !ts.conf.azureTests {
		ts.Run(ListObjectsV2_with_checksum)
	}
	ts.Run(ListObjectsV2_invalid_parent_prefix)
	ts.Run(ListObjectsV2_should_not_list_pending_mps)
	ts.Run(ListObjectsV2_mp_masking_start_after)
	ts.Run(ListObjectsV2_mp_masking_truncation)
	ts.Run(ListObjectsV2_mp_masking_delimiter)
	ts.Run(ListObjectsV2_ignores_request_body)
	if ts.conf.sseEnabled {
		ts.Run(ListObjectsV2_sse)
	}
}

// VD stands for Versioning Disabled
func TestListObjectVersions_VD(ts *TestState) {
	ts.Run(ListObjectVersions_VD_success)
	ts.Run(ListObjectVersions_VD_key_marker)
	ts.Run(ListObjectVersions_VD_max_keys_0)
}

func TestDeleteObject(ts *TestState) {
	ts.Run(DeleteObject_non_existing_object)
	ts.Run(DeleteObject_directory_object_noslash)
	ts.Run(DeleteObject_non_existing_dir_object)
	ts.Run(DeleteObject_directory_object)
	ts.Run(DeleteObject_non_empty_dir_obj)
	ts.Run(DeleteObject_conditional_writes)
	ts.Run(DeleteObject_conditional_wildcard)
	ts.Run(DeleteObject_conditional_non_existing_object)
	ts.Run(DeleteObject_conditional_with_version_id)
	ts.Run(DeleteObject_conditional_date_formats)
	ts.Run(DeleteObject_conditional_size_formats)
	ts.Run(DeleteObject_conditional_invalid_values)
	ts.Run(DeleteObject_success)
	ts.Run(DeleteObject_success_status_code)
	ts.Run(DeleteObject_incorrect_expected_bucket_owner)
	ts.Run(DeleteObject_expected_bucket_owner)
	ts.Run(DeleteObject_empty_version_id)
	if ts.conf.sseEnabled {
		ts.Run(DeleteObject_sse_conditional_size)
	}
}

func TestDeleteObjects(ts *TestState) {
	ts.Run(DeleteObjects_non_existing_bucket)
	ts.Run(DeleteObjects_empty_input)
	ts.Run(DeleteObjects_non_existing_objects)
	ts.Run(DeleteObjects_success)
	ts.Run(DeleteObjects_quiet_mode)
	ts.Run(DeleteObjects_conditional)
	ts.Run(DeleteObjects_conditional_last_modified_time)
	ts.Run(DeleteObjects_last_modified_time_formats)
	ts.Run(DeleteObjects_invalid_last_modified_time)
	ts.Run(DeleteObjects_key_limit)
	ts.Run(DeleteObjects_invalid_object_keys)
	ts.Run(DeleteObjects_body_size_limit)
}

func TestCopyObject(ts *TestState) {
	ts.Run(CopyObject_non_existing_dst_bucket)
	ts.Run(CopyObject_not_owned_source_bucket)
	ts.Run(CopyObject_incorrect_expected_bucket_owner)
	ts.Run(CopyObject_expected_bucket_owner)
	ts.Run(CopyObject_copy_to_itself_invalid_directive)
	ts.Run(CopyObject_should_replace_tagging)
	ts.Run(CopyObject_should_copy_tagging)
	ts.Run(CopyObject_invalid_tagging_directive)
	ts.Run(CopyObject_range_headers)
	ts.Run(CopyObject_to_itself_with_new_metadata)
	ts.Run(CopyObject_long_metadata)
	ts.Run(CopyObject_copy_source_starting_with_slash)
	ts.Run(CopyObject_invalid_copy_source)
	ts.Run(CopyObject_copy_source_encoded_version_id_separator)
	ts.Run(CopyObject_non_existing_dir_object)
	ts.Run(CopyObject_should_copy_meta_props)
	ts.Run(CopyObject_should_not_copy_website_redirect_without_user_metadata)
	ts.Run(CopyObject_should_replace_meta_props)
	ts.Run(CopyObject_overwrite_resets_attributes)
	ts.Run(CopyObject_invalid_website_redirect_location)
	ts.Run(CopyObject_default_content_type_with_replace_metadata)
	ts.Run(CopyObject_missing_bucket_lock)
	ts.Run(CopyObject_invalid_legal_hold)
	ts.Run(CopyObject_invalid_object_lock_mode)
	ts.Run(CopyObject_with_legal_hold)
	ts.Run(CopyObject_with_retention_lock)
	ts.Run(CopyObject_conditional_reads)
	ts.Run(CopyObject_conditional_reads_date_formats)
	ts.Run(CopyObject_conditional_writes)
	ts.Run(CopyObject_conditional_writes_precedence)
	ts.Run(CopyObject_object_acl_not_supported)
	//TODO: remove the condition after implementing checksums in azure
	if !ts.conf.azureTests {
		ts.Run(CopyObject_invalid_checksum_algorithm)
		ts.Run(CopyObject_create_checksum_on_copy)
		ts.Run(CopyObject_should_copy_the_existing_checksum)
		ts.Run(CopyObject_should_replace_the_existing_checksum)
		ts.Run(CopyObject_to_itself_by_replacing_the_checksum)
		// azure doesn't support these metadata characters
		ts.Run(CopyObject_with_metadata)
	}
	// posix can't store keys holding dot segments, see
	// CopyObject_dot_segment_copy_source
	if ts.conf.azureTests {
		ts.Run(CopyObject_dot_segment_object_names)
	}
	ts.Run(CopyObject_with_special_characters)
	ts.Run(CopyObject_success)
	if ts.conf.tlsStatus {
		ts.Run(CopyObject_sse_c_invalid_copy_source_headers)
	}
	ts.Run(CopyObject_cross_bucket_server_side_copy)
	ts.Run(CopyObject_source_bucket_expected_owner)
	ts.Run(CopyObject_incorrect_source_bucket_expected_owner)
	ts.Run(CopyObject_non_empty_body)
	ts.Run(CopyObject_sse_invalid_headers)
	if ts.conf.sseEnabled {
		ts.Run(CopyObject_sse)
		ts.Run(CopyObject_sse_unchanged_copy_to_itself)
		ts.Run(CopyObject_sse_kms_context)
		ts.Run(CopyObject_sse_policy_conditions)
	} else {
		ts.Run(CopyObject_copy_to_itself)
		ts.Run(CopyObject_unsupported_sse_not_implemented)
	}
	if ts.conf.sseKMSEnabled() {
		ts.Run(CopyObject_sse_kms_bucket_default)
	}
	if ts.conf.sseCEnabled() {
		ts.Run(CopyObject_sse_c_invalid_source_keys)
		ts.Run(CopyObject_sse_c_key_rotation)
		ts.Run(CopyObject_sse_c_blocked)
	}
}

func TestPutObjectTagging(ts *TestState) {
	ts.Run(PutObjectTagging_non_existing_object)
	ts.Run(PutObjectTagging_long_tags)
	ts.Run(PutObjectTagging_duplicate_keys)
	ts.Run(PutObjectTagging_tag_count_limit)
	ts.Run(PutObjectTagging_invalid_tags)
	ts.Run(PutObjectTagging_invalid_tag_error_fields)
	ts.Run(PutObjectTagging_success)
	ts.Run(PutObjectTagging_empty_version_id)
	ts.Run(PutObjectTagging_body_size_limit)
}

func TestGetObjectTagging(ts *TestState) {
	ts.Run(GetObjectTagging_non_existing_object)
	ts.Run(GetObjectTagging_unset_tags)
	ts.Run(GetObjectTagging_invalid_parent)
	ts.Run(GetObjectTagging_success)
	ts.Run(GetObjectTagging_empty_version_id)
}

func TestDeleteObjectTagging(ts *TestState) {
	ts.Run(DeleteObjectTagging_non_existing_object)
	ts.Run(DeleteObjectTagging_success_status)
	ts.Run(DeleteObjectTagging_success)
	ts.Run(DeleteObjectTagging_expected_bucket_owner)
	ts.Run(DeleteObjectTagging_empty_version_id)
}

func TestCreateMultipartUpload(ts *TestState) {
	ts.Run(CreateMultipartUpload_non_existing_bucket)
	ts.Run(CreateMultipartUpload_long_metadata)
	ts.Run(CreateMultipartUpload_with_metadata)
	ts.Run(CreateMultipartUpload_invalid_website_redirect_location)
	ts.Run(CreateMultipartUpload_with_tagging)
	ts.Run(CreateMultipartUpload_with_object_lock)
	ts.Run(CreateMultipartUpload_with_object_lock_not_enabled)
	ts.Run(CreateMultipartUpload_with_object_lock_invalid_retention)
	ts.Run(CreateMultipartUpload_past_retain_until_date)
	ts.Run(CreateMultipartUpload_invalid_legal_hold)
	ts.Run(CreateMultipartUpload_invalid_object_lock_mode)
	ts.Run(CreateMultipartUpload_object_acl_not_supported)
	//TODO: remove the condition after implementing checksums in azure
	if !ts.conf.azureTests {
		ts.Run(CreateMultipartUpload_invalid_checksum_algorithm)
		ts.Run(CreateMultipartUpload_empty_checksum_algorithm_with_checksum_type)
		ts.Run(CreateMultipartUpload_type_algo_mismatch)
		ts.Run(CreateMultipartUpload_invalid_checksum_type)
		ts.Run(CreateMultipartUpload_valid_algo_type)
	}
	ts.Run(CreateMultipartUpload_success)
	ts.Run(CreateMultipartUpload_non_empty_body)
	ts.Run(CreateMultipartUpload_sse_invalid_headers)
	if ts.conf.sseEnabled {
		ts.Run(CreateMultipartUpload_sse)
		ts.Run(CreateMultipartUpload_sse_policy_conditions)
		ts.Run(CreateMultipartUpload_sse_kms_context)
	} else {
		ts.Run(CreateMultipartUpload_unsupported_sse_not_implemented)
	}
	if ts.conf.sseKMSEnabled() {
		ts.Run(CreateMultipartUpload_sse_kms_bucket_default)
	}
	if ts.conf.sseCEnabled() {
		ts.Run(CreateMultipartUpload_sse_c_blocked)
	}
}

func TestUploadPart(ts *TestState) {
	ts.Run(UploadPart_non_existing_bucket)
	ts.Run(UploadPart_invalid_part_number)
	ts.Run(UploadPart_non_existing_key)
	ts.Run(UploadPart_non_existing_mp_upload)
	ts.Run(UploadPart_upload_id_path_traversal)
	ts.Run(UploadPart_malformed_upload_id)
	//TODO: remove the condition after implementing checksums in azure
	if !ts.conf.azureTests {
		ts.Run(UploadPart_multiple_checksum_headers)
		ts.Run(UploadPart_invalid_checksum_header)
		ts.Run(UploadPart_checksum_header_and_algo_mismatch)
		ts.Run(UploadPart_checksum_algorithm_mistmatch_on_initialization)
		ts.Run(UploadPart_checksum_algorithm_mistmatch_on_initialization_with_value)
		ts.Run(UploadPart_incorrect_checksums)
		ts.Run(UploadPart_no_checksum_with_full_object_checksum_type)
		ts.Run(UploadPart_no_checksum_with_composite_checksum_type)
		ts.Run(UploadPart_with_checksums_success)
		ts.Run(UploadPart_concurrent_abort)
		ts.Run(UploadPart_concurrent_complete)
	}
	ts.Run(UploadPart_success)
	ts.Run(UploadPart_multipart_form_data_body)
	ts.Run(UploadPart_plain_body_with_decoded_length)
	ts.Run(UploadPart_etag_quoting_consistency)
	ts.Run(UploadPart_object_lock_checksum_required)
	ts.Run(UploadPart_default_retention_checksum_required)
	ts.Run(UploadPart_sse_unsupported_headers)
	if ts.conf.sseEnabled {
		ts.Run(UploadPart_sse)
		ts.Run(UploadPart_sse_policy_conditions)
	}
	if ts.conf.sseCEnabled() {
		ts.Run(UploadPart_sse_c_invalid_keys)
		ts.Run(UploadPart_sse_c_blocked)
	}
}

func TestUploadPartCopy(ts *TestState) {
	ts.Run(UploadPartCopy_non_existing_bucket)
	ts.Run(UploadPartCopy_incorrect_uploadId)
	ts.Run(UploadPartCopy_upload_id_path_traversal)
	ts.Run(UploadPartCopy_malformed_upload_id)
	ts.Run(UploadPartCopy_incorrect_object_key)
	ts.Run(UploadPartCopy_invalid_part_number)
	ts.Run(UploadPartCopy_invalid_copy_source)
	ts.Run(UploadPartCopy_copy_source_encoded_version_id_separator)
	ts.Run(UploadPartCopy_non_existing_source_bucket)
	ts.Run(UploadPartCopy_non_existing_source_object_key)
	ts.Run(UploadPartCopy_success)
	ts.Run(UploadPartCopy_ignores_range_header)
	ts.Run(UploadPartCopy_by_range_invalid_ranges)
	ts.Run(UploadPartCopy_exceeding_copy_source_range)
	ts.Run(UploadPartCopy_greater_range_than_obj_size)
	ts.Run(UploadPartCopy_by_range_success)
	//TODO: remove the condition after implementing checksums in azure
	if !ts.conf.azureTests {
		ts.Run(UploadPartCopy_should_copy_the_checksum)
		ts.Run(UploadPartCopy_range_checksum_all_algorithms)
		ts.Run(UploadPartCopy_ranges_crc64nvme_full_object_complete)
		ts.Run(UploadPartCopy_whole_composite_source_complete)
		ts.Run(UploadPartCopy_should_not_copy_the_checksum)
		ts.Run(UploadPartCopy_should_calculate_the_checksum)
		ts.Run(UploadPartCopy_conditional_reads)
		ts.Run(UploadPartCopy_conditional_reads_date_formats)
	}
	ts.Run(UploadPartCopy_source_bucket_expected_owner)
	ts.Run(UploadPartCopy_incorrect_source_bucket_expected_owner)
	ts.Run(UploadPartCopy_non_empty_body)
	ts.Run(UploadPartCopy_sse_unsupported_headers)
	if ts.conf.sseEnabled {
		ts.Run(UploadPartCopy_sse)
		ts.Run(UploadPartCopy_sse_policy_conditions)
	}
	if ts.conf.sseCEnabled() {
		ts.Run(UploadPartCopy_sse_c_invalid_keys)
		ts.Run(UploadPartCopy_sse_c_blocked)
	}
}

func TestListParts(ts *TestState) {
	ts.Run(ListParts_incorrect_uploadId)
	ts.Run(ListParts_upload_id_path_traversal)
	ts.Run(ListParts_malformed_upload_id)
	ts.Run(ListParts_incorrect_object_key)
	ts.Run(ListParts_invalid_max_parts)
	ts.Run(ListParts_invalid_part_number_marker)
	ts.Run(ListParts_default_max_parts)
	ts.Run(ListParts_exceeding_max_parts)
	ts.Run(ListParts_zero_max_parts)
	ts.Run(ListParts_truncated)
	//TODO: remove the condition after implementing checksums in azure
	if !ts.conf.azureTests {
		ts.Run(ListParts_with_checksums)
		ts.Run(ListParts_null_checksums)
	}
	ts.Run(ListParts_success)
	ts.Run(ListParts_sse_unsupported_headers)
	if ts.conf.tlsStatus {
		ts.Run(ListParts_sse_c_invalid_headers)
	}
	if ts.conf.sseEnabled {
		ts.Run(ListParts_sse)
	}
	if ts.conf.sseCEnabled() {
		ts.Run(ListParts_sse_c_checksum_key)
	}
}

func TestGetPart(ts *TestState) {
	ts.Run(GetPart_missing_upload_id)
	ts.Run(GetPart_missing_part_number)
	ts.Run(GetPart_invalid_part_number)
	ts.Run(GetPart_unsupported_headers)
	ts.Run(GetPart_unsupported_query_params)
	ts.Run(GetPart_invalid_range)
	ts.Run(GetPart_invalid_checksum_mode)
	ts.Run(GetPart_validation_order)
	ts.Run(GetPart_non_existing_bucket)
	ts.Run(GetPart_non_existing_upload)
	ts.Run(GetPart_incorrect_object_key)
	ts.Run(GetPart_aborted_upload)
	ts.Run(GetPart_non_existing_upload_access)
	// The parts of an azure upload in progress are blocks that aren't
	// committed yet, which can't be read: only a completed upload is.
	if !ts.conf.azureTests {
		ts.Run(GetPart_part_number_formats)
		ts.Run(GetPart_non_existing_part)
		ts.Run(GetPart_success)
		ts.Run(GetPart_overwritten_part)
		ts.Run(GetPart_empty_part)
		ts.Run(GetPart_range)
		ts.Run(GetPart_unsatisfiable_range)
		ts.Run(GetPart_checksum_mode)
		ts.Run(GetPart_with_checksums)
		ts.Run(GetPart_presigned_url)
		ts.Run(GetPart_completed_part_left_out)
		ts.Run(GetPart_completed_with_upload_in_progress)
		ts.Run(GetPart_access_denied)
		ts.Run(GetPart_policy_actions)
		ts.Run(GetPart_policy_explicit_deny)
		ts.Run(GetPart_acl_read_grant)
		ts.Run(GetPart_anonymous_access)
		// On Windows a part that is open for reading can't be replaced by
		// UploadPart, and its upload can't be renamed by
		// CompleteMultipartUpload.
		if !ts.conf.windowsTests {
			ts.Run(GetPart_race_upload_part)
			ts.Run(GetPart_race_complete)
		}
	}
	ts.Run(GetPart_completed_success)
	ts.Run(GetPart_completed_range)
	ts.Run(GetPart_completed_non_consecutive_parts)
	ts.Run(GetPart_completed_replaced_object)
	ts.Run(GetPart_completed_copied_object)
	if ts.conf.versioningEnabled {
		ts.Run(GetPart_versioning_version_id)
		ts.Run(GetPart_versioning_null_version)
		ts.Run(GetPart_policy_versioning_actions)
	}
	ts.Run(GetPart_sse_unsupported_headers)
	if ts.conf.sseEnabled {
		ts.Run(GetPart_sse)
	}
	if ts.conf.sseCEnabled() {
		ts.Run(GetPart_sse_c_not_supported)
	}
}

func TestListMultipartUploads(ts *TestState) {
	ts.Run(ListMultipartUploads_non_existing_bucket)
	ts.Run(ListMultipartUploads_empty_result)
	ts.Run(ListMultipartUploads_invalid_max_uploads)
	ts.Run(ListMultipartUploads_max_uploads)
	ts.Run(ListMultipartUploads_next_markers_not_truncated)
	ts.Run(ListMultipartUploads_exceeding_max_uploads)
	ts.Run(ListMultipartUploads_ignore_upload_id_marker)
	ts.Run(ListMultipartUploads_invalid_uploadId_marker)
	ts.Run(ListMultipartUploads_keyMarker_not_from_list)
	ts.Run(ListMultipartUploads_upload_id_marker_with_key_marker)
	ts.Run(ListMultipartUploads_delimiter_truncated)
	ts.Run(ListMultipartUploads_upload_id_marker_truncated)
	ts.Run(ListMultipartUploads_prefix)
	ts.Run(ListMultipartUploads_both_delimiter_and_prefix)
	ts.Run(ListMultipartUploads_url_encoding)
	ts.Run(ListMultipartUploads_delimiter_no_matches)
	ts.Run(ListMultipartUploads_with_upload_id)
	//TODO: remove the condition after implementing checksums in azure
	if !ts.conf.azureTests {
		ts.Run(ListMultipartUploads_with_checksums)
	}
}

func TestAbortMultipartUpload(ts *TestState) {
	ts.Run(AbortMultipartUpload_non_existing_bucket)
	ts.Run(AbortMultipartUpload_incorrect_uploadId)
	ts.Run(AbortMultipartUpload_upload_id_path_traversal)
	ts.Run(AbortMultipartUpload_incorrect_object_key)
	ts.Run(AbortMultipartUpload_success)
	ts.Run(AbortMultipartUpload_success_status_code)
	ts.Run(AbortMultipartUpload_if_match_initiated_time)
	ts.Run(AbortMultipartUpload_if_match_initiated_time_date_formats)
	ts.Run(AbortMultipartUpload_if_match_initiated_time_invalid_date_first)
}

func TestCompleteMultipartUpload(ts *TestState) {
	ts.Run(CompletedMultipartUpload_non_existing_bucket)
	ts.Run(CompleteMultipartUpload_upload_id_path_traversal)
	ts.Run(CompleteMultipartUpload_malformed_upload_id)
	ts.Run(CompleteMultipartUpload_incorrect_part_number)
	ts.Run(CompleteMultipartUpload_invalid_part_number)
	ts.Run(CompleteMultipartUpload_default_content_type)
	ts.Run(CompleteMultipartUpload_overwrite_resets_attributes)
	ts.Run(CompleteMultipartUpload_invalid_ETag)
	ts.Run(CompleteMultipartUpload_invalid_ETag_error_fields)
	ts.Run(CompleteMultipartUpload_small_upload_size)
	ts.Run(CompleteMultipartUpload_empty_parts)
	ts.Run(CompleteMultipartUpload_missing_part_fields)
	ts.Run(CompleteMultipartUpload_incorrect_parts_order)
	ts.Run(CompleteMultipartUpload_mpu_object_size)
	ts.Run(CompleteMultipartUpload_conditional_writes)
	//TODO: remove the condition after implementing checksums in azure
	if !ts.conf.azureTests {
		ts.Run(CompleteMultipartUpload_invalid_checksum_type)
		ts.Run(CompleteMultipartUpload_invalid_checksum_part)
		ts.Run(CompleteMultipartUpload_multiple_checksum_part)
		ts.Run(CompleteMultipartUpload_incorrect_checksum_part)
		ts.Run(CompleteMultipartUpload_different_checksum_part)
		ts.Run(CompleteMultipartUpload_missing_part_checksum)
		ts.Run(CompleteMultipartUpload_multiple_final_checksums)
		ts.Run(CompleteMultipartUpload_invalid_final_checksums)
		ts.Run(CompleteMultipartUpload_incorrect_final_checksums)
		ts.Run(CompleteMultipartUpload_should_calculate_the_final_checksum_full_object)
		ts.Run(CompleteMultipartUpload_should_verify_the_final_checksum)
		ts.Run(CompleteMultipartUpload_should_verify_final_composite_checksum)
		ts.Run(CompleteMultipartUpload_invalid_final_composite_checksum)
		ts.Run(CompleteMultipartUpload_checksum_type_mismatch)
		ts.Run(CompleteMultipartUpload_should_ignore_the_final_checksum)
		ts.Run(CompleteMultipartUpload_should_succeed_without_final_checksum_type)
		// azure doesn't support these metadata characters
		ts.Run(CompleteMultipartUpload_with_metadata)
	}
	ts.Run(CompleteMultipartUpload_success)
	ts.Run(CompleteMultipartUpload_already_completed)
	ts.Run(CompleteMultipartUpload_upload_of_another_bucket)
	ts.Run(CompleteMultipartUpload_upload_of_another_key)
	ts.Run(CompleteMultipartUpload_non_existing_upload_existing_key)
	ts.Run(CompleteMultipartUpload_aborted_upload_existing_key)
	ts.Run(CompleteMultipartUpload_already_completed_overwritten)
	// azure keeps no ETag of the completed parts to compare a retry with
	if !ts.conf.azureTests {
		ts.Run(CompleteMultipartUpload_already_completed_different_parts)
	}
	if !(ts.conf.azureTests || ts.conf.sidecarTests) {
		ts.Run(CompleteMultipartUpload_racey_success)
		ts.Run(CompleteMultipartUpload_racey_data_integrity)
	}
	ts.Run(CompleteMultipartUpload_body_size_limit)
	ts.Run(CompleteMultipartUpload_sse_unsupported_headers)
	if ts.conf.sseEnabled {
		ts.Run(CompleteMultipartUpload_sse)
		ts.Run(CompleteMultipartUpload_sse_checksums)
		ts.Run(CompleteMultipartUpload_sse_small_part)
		ts.Run(CompleteMultipartUpload_sse_policy_conditions)
	}
	if ts.conf.sseCEnabled() {
		ts.Run(CompleteMultipartUpload_sse_c_keys)
	}
}

func TestPutBucketAcl(ts *TestState) {
	ts.Run(PutBucketAcl_non_existing_bucket)
	ts.Run(PutBucketAcl_disabled)
	ts.Run(PutBucketAcl_none_of_the_options_specified)
	ts.Run(PutBucketAcl_invalid_canned_acl)
	ts.Run(PutBucketAcl_invalid_acl_canned_and_acp)
	ts.Run(PutBucketAcl_invalid_acl_canned_and_grants)
	ts.Run(PutBucketAcl_invalid_acl_acp_and_grants)
	ts.Run(PutBucketAcl_invalid_owner)
	ts.Run(PutBucketAcl_invalid_owner_not_in_body)
	ts.Run(PutBucketAcl_invalid_empty_owner_id_in_body)
	ts.Run(PutBucketAcl_invalid_permission_in_body)
	ts.Run(PutBucketAcl_invalid_grantee_type_in_body)
	ts.Run(PutBucketAcl_empty_grantee_ID_in_body)
	ts.Run(PutBucketAcl_missing_grantee_in_body)
	ts.Run(PutBucketAcl_malformed_group_grantee_in_body)
	ts.Run(PutBucketAcl_invalid_group_uri_in_body)
	ts.Run(PutBucketAcl_unsupported_group_in_body)
	ts.Run(PutBucketAcl_success_access_denied)
	ts.Run(PutBucketAcl_success_grants)
	ts.Run(PutBucketAcl_success_canned_acl)
	ts.Run(PutBucketAcl_success_acp)
	ts.Run(PutBucketAcl_success_grant_headers_round_trip)
	ts.Run(PutBucketAcl_success_group_grantee)
	ts.Run(PutBucketAcl_success_canned_acl_round_trip)
	ts.Run(PutBucketAcl_success_all_users_full_control)
	ts.Run(PutBucketAcl_body_size_limit)
}

func TestGetBucketAcl(ts *TestState) {
	ts.Run(GetBucketAcl_non_existing_bucket)
	ts.Run(GetBucketAcl_translation_canned_public_read)
	ts.Run(GetBucketAcl_translation_canned_public_read_write)
	ts.Run(GetBucketAcl_translation_canned_private)
	ts.Run(GetBucketAcl_access_denied)
	ts.Run(GetBucketAcl_success)
}

func TestPutBucketPolicy(ts *TestState) {
	ts.Run(PutBucketPolicy_non_existing_bucket)
	ts.Run(PutBucketPolicy_invalid_json)
	ts.Run(PutBucketPolicy_statement_not_provided)
	ts.Run(PutBucketPolicy_empty_statement)
	ts.Run(PutBucketPolicy_invalid_effect)
	ts.Run(PutBucketPolicy_invalid_action)
	ts.Run(PutBucketPolicy_empty_principals_string)
	ts.Run(PutBucketPolicy_empty_principals_array)
	ts.Run(PutBucketPolicy_principals_aws_struct_empty_string)
	ts.Run(PutBucketPolicy_principals_aws_struct_empty_string_slice)
	ts.Run(PutBucketPolicy_principals_incorrect_wildcard_usage)
	ts.Run(PutBucketPolicy_non_existing_principals)
	ts.Run(PutBucketPolicy_empty_resources_string)
	ts.Run(PutBucketPolicy_empty_resources_array)
	ts.Run(PutBucketPolicy_invalid_resource_prefix)
	ts.Run(PutBucketPolicy_invalid_resource_with_starting_slash)
	ts.Run(PutBucketPolicy_duplicate_resource)
	ts.Run(PutBucketPolicy_incorrect_bucket_name)
	ts.Run(PutBucketPolicy_action_resource_mismatch)
	ts.Run(PutBucketPolicy_explicit_deny)
	ts.Run(PutBucketPolicy_multi_wildcard_resource)
	ts.Run(PutBucketPolicy_any_char_match)
	ts.Run(PutBucketPolicy_version)
	ts.Run(PutBucketPolicy_success)
	ts.Run(PutBucketPolicy_status)
	ts.Run(PutBucketPolicy_condition_invalid_operator)
	ts.Run(PutBucketPolicy_condition_invalid_key)
	ts.Run(PutBucketPolicy_condition_action_mismatch)
	ts.Run(PutBucketPolicy_condition_conditional_write_keys)
	ts.Run(PutBucketPolicy_condition_encryption_keys)
	ts.Run(PutBucketPolicy_condition_signature_keys)
	ts.Run(PutBucketPolicy_condition_invalid_ip)
	ts.Run(PutBucketPolicy_normalized_size_limit)
	ts.Run(PutBucketPolicy_body_size_limit)
}

func TestGetBucketPolicy(ts *TestState) {
	ts.Run(GetBucketPolicy_non_existing_bucket)
	ts.Run(GetBucketPolicy_not_set)
	ts.Run(GetBucketPolicy_success)
}

func TestGetBucketPolicyStatus(ts *TestState) {
	ts.Run(GetBucketPolicyStatus_non_existing_bucket)
	ts.Run(GetBucketPolicyStatus_no_such_bucket_policy)
	ts.Run(GetBucketPolicyStatus_success)
}

func TestDeleteBucketPolicy(ts *TestState) {
	ts.Run(DeleteBucketPolicy_non_existing_bucket)
	ts.Run(DeleteBucketPolicy_remove_before_setting)
	ts.Run(DeleteBucketPolicy_success)
}

func TestPutBucketCors(ts *TestState) {
	ts.Run(PutBucketCors_non_existing_bucket)
	ts.Run(PutBucketCors_empty_cors_rules)
	ts.Run(PutBucketCors_invalid_allowed_origins)
	ts.Run(PutBucketCors_invalid_method)
	ts.Run(PutBucketCors_invalid_header)
	ts.Run(PutBucketCors_multiple_wildcard_allowed_header)
	ts.Run(PutBucketCors_wildcard_expose_header)
	ts.Run(PutBucketCors_rules_limit)
	ts.Run(PutBucketCors_md5)
	ts.Run(PutBucketCors_success)
	ts.Run(PutBucketCors_body_size_limit)
}

func TestGetBucketCors(ts *TestState) {
	ts.Run(GetBucketCors_non_existing_bucket)
	ts.Run(GetBucketCors_no_such_bucket_cors)
	ts.Run(GetBucketCors_success)
}

func TestDeleteBucketCors(ts *TestState) {
	ts.Run(DeleteBucketCors_non_existing_bucket)
	ts.Run(DeleteBucketCors_success)
}

func TestPutBucketWebsite(ts *TestState) {
	ts.Run(PutBucketWebsite_non_existing_bucket)
	ts.Run(PutBucketWebsite_empty_suffix)
	ts.Run(PutBucketWebsite_empty_configuration)
	ts.Run(PutBucketWebsite_suffix_with_slash)
	ts.Run(PutBucketWebsite_invalid_redirect_protocol)
	ts.Run(PutBucketWebsite_redirectAll_index_error_routingRules)
	ts.Run(PutBucketWebsite_invalid_routing_rule_protocol)
	ts.Run(PutBucketWebsite_empty_routing_rule_condition)
	ts.Run(PutBucketWebsite_empty_routing_rule_redirect)
	ts.Run(PutBucketWebsite_empty_error_document_key)
	ts.Run(PutBucketWebsite_too_many_routing_rules)
	ts.Run(PutBucketWebsite_routing_rule_replace_key_and_prefix)
	ts.Run(PutBucketWebsite_invalid_http_redirect_code)
	ts.Run(PutBucketWebsite_invalid_http_error_code)
	ts.Run(PutBucketWebsite_request_too_large)
	ts.Run(PutBucketWebsite_success)
	ts.Run(PutBucketWebsite_success_redirect_all)
	ts.Run(PutBucketWebsite_body_size_limit)
}

func TestGetBucketWebsite(ts *TestState) {
	ts.Run(GetBucketWebsite_non_existing_bucket)
	ts.Run(GetBucketWebsite_no_such_website_config)
	ts.Run(GetBucketWebsite_success)
	ts.Run(GetBucketWebsite_success_redirect_all)
}

func TestDeleteBucketWebsite(ts *TestState) {
	ts.Run(DeleteBucketWebsite_non_existing_bucket)
	ts.Run(DeleteBucketWebsite_success)
}

func TestWebsiteHosting(ts *TestState) {
	ts.Run(WebsiteHosting_error_document_served)
	ts.Run(WebsiteHosting_error_document_not_found)
	ts.Run(WebsiteHosting_no_error_document)
	ts.Run(WebsiteHosting_no_bucket_in_request_location)
	ts.Run(WebsiteHosting_private_object_and_error_document)
	ts.Run(WebsiteHosting_routing_rule_post_request_redirect)
	ts.Run(WebsiteHosting_routing_rule_pre_request_redirect)
	ts.Run(WebsiteHosting_routing_rule_prefix_and_error_redirect)
	ts.Run(WebsiteHosting_routing_rule_no_match_serves_error_document)
	ts.Run(WebsiteHosting_redirect_all_requests)
	ts.Run(WebsiteHosting_object_redirect_location)
	ts.Run(WebsiteHosting_index_document)
	ts.Run(WebsiteHosting_index_error_document_and_routing_rules)
	ts.Run(WebsiteHosting_get_cors_headers)
	ts.Run(WebsiteHosting_head_cors_headers)
	ts.Run(WebsiteHosting_options_preflight_access_granted)
	ts.Run(WebsiteHosting_options_preflight_access_forbidden)
	ts.Run(WebsiteHosting_options_preflight_missing_origin)
	ts.Run(WebsiteHosting_url_encoded_object_key)
}

func TestPreflightOPTIONSEndpoint(ts *TestState) {
	ts.Run(PreflightOPTIONS_non_existing_bucket)
	ts.Run(PreflightOPTIONS_missing_origin)
	ts.Run(PreflightOPTIONS_invalid_request_method)
	ts.Run(PreflightOPTIONS_invalid_request_headers)
	ts.Run(PreflightOPTIONS_unset_bucket_cors)
	ts.Run(PreflightOPTIONS_access_forbidden)
	ts.Run(PreflightOPTIONS_access_granted)
}

func TestCORSMiddleware(ts *TestState) {
	ts.Run(CORSMiddleware_invalid_method)
	ts.Run(CORSMiddleware_invalid_headers)
	ts.Run(CORSMiddleware_access_forbidden)
	ts.Run(CORSMiddleware_access_granted)
}

func TestPutObjectLockConfiguration(ts *TestState) {
	ts.Run(PutObjectLockConfiguration_non_existing_bucket)
	ts.Run(PutObjectLockConfiguration_empty_request_body)
	ts.Run(PutObjectLockConfiguration_malformed_body)
	if !ts.conf.versioningEnabled {
		ts.Run(PutObjectLockConfiguration_not_enabled_on_bucket_creation)
	}
	ts.Run(PutObjectLockConfiguration_invalid_status)
	ts.Run(PutObjectLockConfiguration_invalid_mode)
	ts.Run(PutObjectLockConfiguration_both_years_and_days)
	ts.Run(PutObjectLockConfiguration_invalid_years_days)
	ts.Run(PutObjectLockConfiguration_default_retention_missing_period)
	ts.Run(PutObjectLockConfiguration_rule_without_default_retention)
	ts.Run(PutObjectLockConfiguration_success)
	ts.Run(PutObjectLockConfiguration_body_size_limit)
}

func TestGetObjectLockConfiguration(ts *TestState) {
	ts.Run(GetObjectLockConfiguration_non_existing_bucket)
	ts.Run(GetObjectLockConfiguration_unset_config)
	ts.Run(GetObjectLockConfiguration_no_default_retention)
	ts.Run(GetObjectLockConfiguration_success)
}

func TestPutObjectRetention(ts *TestState) {
	ts.Run(PutObjectRetention_non_existing_bucket)
	ts.Run(PutObjectRetention_non_existing_object)
	ts.Run(PutObjectRetention_unset_bucket_object_lock_config)
	ts.Run(PutObjectRetention_expired_retain_until_date)
	ts.Run(PutObjectRetention_invalid_mode)
	ts.Run(PutObjectRetention_overwrite_compliance_mode)
	ts.Run(PutObjectRetention_overwrite_compliance_with_compliance)
	ts.Run(PutObjectRetention_overwrite_governance_with_governance)
	ts.Run(PutObjectRetention_overwrite_governance_without_bypass_specified)
	ts.Run(PutObjectRetention_overwrite_governance_with_permission)
	ts.Run(PutObjectRetention_shorten_governance_without_bypass)
	ts.Run(PutObjectRetention_shorten_governance_with_bypass)
	ts.Run(PutObjectRetention_shorten_compliance_denied)
	ts.Run(PutObjectRetention_rewrite_same_date)
	ts.Run(PutObjectRetention_success)
	ts.Run(PutObjectRetention_empty_version_id)
	ts.Run(PutObjectRetention_body_size_limit)
}

func TestGetObjectRetention(ts *TestState) {
	ts.Run(GetObjectRetention_non_existing_bucket)
	ts.Run(GetObjectRetention_non_existing_object)
	ts.Run(GetObjectRetention_disabled_lock)
	ts.Run(GetObjectRetention_unset_config)
	ts.Run(GetObjectRetention_success)
	ts.Run(GetObjectRetention_retain_until_date_format)
	ts.Run(GetObjectRetention_empty_version_id)
}

func TestPutObjectLegalHold(ts *TestState) {
	ts.Run(PutObjectLegalHold_non_existing_bucket)
	ts.Run(PutObjectLegalHold_non_existing_object)
	ts.Run(PutObjectLegalHold_invalid_body)
	ts.Run(PutObjectLegalHold_invalid_status)
	ts.Run(PutObjectLegalHold_unset_bucket_object_lock_config)
	ts.Run(PutObjectLegalHold_success)
	ts.Run(PutObjectLegalHold_empty_version_id)
	ts.Run(PutObjectLegalHold_body_size_limit)
}

func TestGetObjectLegalHold(ts *TestState) {
	ts.Run(GetObjectLegalHold_non_existing_bucket)
	ts.Run(GetObjectLegalHold_non_existing_object)
	ts.Run(GetObjectLegalHold_disabled_lock)
	ts.Run(GetObjectLegalHold_unset_config)
	ts.Run(GetObjectLegalHold_success)
	ts.Run(GetObjectLegalHold_empty_version_id)
}

func TestNotImplementedActions(ts *TestState) {
	// bucket analytics actions
	ts.Run(PutBucketAnalyticsConfiguration_not_implemented)
	ts.Run(GetBucketAnalyticsConfiguration_not_implemented)
	ts.Run(ListBucketAnalyticsConfiguration_not_implemented)
	ts.Run(DeleteBucketAnalyticsConfiguration_not_implemented)
	// bucket encryption actions
	if !ts.conf.sseEnabled {
		ts.Run(PutBucketEncryption_not_implemented)
		ts.Run(GetBucketEncryption_not_implemented)
		ts.Run(DeleteBucketEncryption_not_implemented)
	}
	// bucket intelligent tierieng actions
	ts.Run(PutBucketIntelligentTieringConfiguration_not_implemented)
	ts.Run(GetBucketIntelligentTieringConfiguration_not_implemented)
	ts.Run(ListBucketIntelligentTieringConfiguration_not_implemented)
	ts.Run(DeleteBucketIntelligentTieringConfiguration_not_implemented)
	// bucket inventory configuration actions
	ts.Run(PutBucketInventoryConfiguration_not_implemented)
	ts.Run(GetBucketInventoryConfiguration_not_implemented)
	ts.Run(ListBucketInventoryConfiguration_not_implemented)
	ts.Run(DeleteBucketInventoryConfiguration_not_implemented)
	// bucket lifecycle configuration actions
	ts.Run(PutBucketLifecycleConfiguration_not_implemented)
	ts.Run(GetBucketLifecycleConfiguration_not_implemented)
	ts.Run(DeleteBucketLifecycle_not_implemented)
	// bucket logging actions
	ts.Run(PutBucketLogging_not_implemented)
	ts.Run(GetBucketLogging_not_implemented)
	// bucket request payment actions
	ts.Run(PutBucketRequestPayment_not_implemented)
	ts.Run(GetBucketRequestPayment_not_implemented)
	// bucket metrics configuration actions
	ts.Run(PutBucketMetricsConfiguration_not_implemented)
	ts.Run(GetBucketMetricsConfiguration_not_implemented)
	ts.Run(ListBucketMetricsConfigurations_not_implemented)
	ts.Run(DeleteBucketMetricsConfiguration_not_implemented)
	// bucket replication actions
	ts.Run(PutBucketReplication_not_implemented)
	ts.Run(GetBucketReplication_not_implemented)
	ts.Run(DeleteBucketReplication_not_implemented)
	// bucket public access block actions
	ts.Run(PutPublicAccessBlock_not_implemented)
	ts.Run(GetPublicAccessBlock_not_implemented)
	ts.Run(DeletePublicAccessBlock_not_implemented)
	// bucket notification actions
	ts.Run(PutBucketNotificationConfiguratio_not_implemented)
	ts.Run(GetBucketNotificationConfiguratio_not_implemented)
	// bucket acceleration actions
	ts.Run(PutBucketAccelerateConfiguration_not_implemented)
	ts.Run(GetBucketAccelerateConfiguration_not_implemented)
	// object acl actions
	ts.Run(PutObjectAcl_not_implemented)
	ts.Run(GetObjectAcl_not_implemented)
}

// TestSSECNotImplemented is for backends that reject SSE-C rather than forward it.
func TestSSECNotImplemented(ts *TestState) {
	ts.Run(PutObject_sse_c_not_implemented)
	ts.Run(PostObject_sse_c_not_implemented)
	ts.Run(GetObject_sse_c_not_implemented)
	ts.Run(HeadObject_sse_c_not_implemented)
	ts.Run(GetObjectAttributes_sse_c_not_implemented)
	ts.Run(CopyObject_sse_c_not_implemented)
	ts.Run(CreateMultipartUpload_sse_c_not_implemented)
	ts.Run(UploadPart_sse_c_not_implemented)
	ts.Run(UploadPartCopy_sse_c_not_implemented)
	ts.Run(CompleteMultipartUpload_sse_c_not_implemented)
}

func TestSSECTransport(ts *TestState) {
	if ts.conf.tlsStatus {
		if !ts.conf.sseEnabled {
			TestSSECNotImplemented(ts)
		}
		return
	}
	ts.Run(PutObject_sse_c_requires_tls)
	ts.Run(GetObject_sse_c_requires_tls)
}

func TestWORMProtection(ts *TestState) {
	ts.Run(WORMProtection_bucket_object_lock_configuration_governance_mode)
	ts.Run(WORMProtection_bucket_object_lock_governance_bypass_delete)
	ts.Run(WORMProtection_bucket_object_lock_governance_bypass_delete_multiple)
	ts.Run(WORMProtection_delete_objects_locked_object_partial_success)
	ts.Run(WORMProtection_object_lock_retention_compliance_locked)
	ts.Run(WORMProtection_object_lock_retention_governance_locked)
	ts.Run(WORMProtection_object_lock_retention_governance_bypass_overwrite_put)
	ts.Run(WORMProtection_object_lock_retention_governance_bypass_overwrite_copy)
	ts.Run(WORMProtection_object_lock_retention_governance_bypass_overwrite_mp)
	ts.Run(WORMProtection_object_lock_retention_governance_bypass_overwrite_post)
	ts.Run(WORMProtection_unable_to_overwrite_locked_object_put)
	ts.Run(WORMProtection_unable_to_overwrite_locked_object_copy)
	ts.Run(WORMProtection_unable_to_overwrite_locked_object_mp)
	ts.Run(WORMProtection_unable_to_overwrite_locked_object_post)
	ts.Run(WORMProtection_object_lock_retention_governance_bypass_delete)
	ts.Run(WORMProtection_object_lock_retention_governance_bypass_delete_mul)
	ts.Run(WORMProtection_object_lock_legal_hold_locked)
	ts.Run(WORMProtection_root_bypass_governance_retention_delete_object)
	ts.Run(WORMProtection_default_retention_applies_to_new_objects)
	ts.Run(WORMProtection_default_retention_survives_rule_change)
	ts.Run(WORMProtection_default_retention_explicit_lock_settings)
	ts.Run(WORMProtection_default_retention_set_at_create_multipart_upload)
	ts.Run(WORMProtection_legal_hold_outlives_expired_retention)
}

func TestFullFlow(ts *TestState) {
	TestAuthentication(ts)
	TestPresignedAuthentication(ts)
	TestCreateBucket(ts)
	TestHeadBucket(ts)
	TestListBuckets(ts)
	TestDeleteBucket(ts)
	TestPutBucketOwnershipControls(ts)
	TestGetBucketOwnershipControls(ts)
	TestDeleteBucketOwnershipControls(ts)
	TestPutBucketTagging(ts)
	TestGetBucketTagging(ts)
	TestDeleteBucketTagging(ts)
	TestGetBucketLocation(ts)
	TestPutObject(ts)
	TestHeadObject(ts)
	TestGetObjectAttributes(ts)
	TestGetObject(ts)
	TestListObjects(ts)
	TestListObjectsV2(ts)
	if !ts.conf.versioningEnabled && !ts.conf.azureTests {
		TestListObjectVersions_VD(ts)
	}
	TestDeleteObject(ts)
	TestDeleteObjects(ts)
	TestCopyObject(ts)
	TestPutObjectTagging(ts)
	TestGetObjectTagging(ts)
	TestDeleteObjectTagging(ts)
	TestCreateMultipartUpload(ts)
	TestUploadPart(ts)
	// UploadPartCopy maps to Azure StageBlockFromURL, which Azurite does not
	// implement (returns HTTP 500 InternalError), so the group is skipped in
	// Azure full-flow. The backend now returns a populated, quoted CopyPartResult
	// ETag (consistent with UploadPart/ListParts); that path is exercised against
	// real Azure rather than Azurite.
	if !ts.conf.azureTests {
		TestUploadPartCopy(ts)
	}
	TestListParts(ts)
	TestGetPart(ts)
	TestListMultipartUploads(ts)
	TestAbortMultipartUpload(ts)
	TestCompleteMultipartUpload(ts)
	TestPutBucketAcl(ts)
	TestGetBucketAcl(ts)
	TestPutBucketPolicy(ts)
	TestGetBucketPolicy(ts)
	TestDeleteBucketPolicy(ts)
	TestPutBucketCors(ts)
	TestGetBucketCors(ts)
	TestDeleteBucketCors(ts)
	TestPutBucketWebsite(ts)
	TestGetBucketWebsite(ts)
	TestDeleteBucketWebsite(ts)
	if ts.conf.sseEnabled {
		TestPutBucketEncryption(ts)
		TestGetBucketEncryption(ts)
		TestDeleteBucketEncryption(ts)
	}
	TestPreflightOPTIONSEndpoint(ts)
	TestPutObjectLockConfiguration(ts)
	TestGetObjectLockConfiguration(ts)
	TestPutObjectRetention(ts)
	TestGetObjectRetention(ts)
	TestPutObjectLegalHold(ts)
	TestGetObjectLegalHold(ts)
	if !ts.conf.versioningEnabled {
		TestWORMProtection(ts)
	}
	TestAccessControl(ts)
	TestRouter(ts)
	TestPostObject(ts)
	TestUnsignedStreaminPayloadTrailer(ts)
	TestSignedStreaminPayload(ts)
	TestSignedStreaminPayloadTrailer(ts)
	// FIXME: The tests should pass for azure as well
	// but this issue should be fixed with https://github.com/versity/versitygw/issues/1336
	if !ts.conf.azureTests {
		TestPublicBuckets(ts)
	}
	if ts.conf.versioningEnabled {
		TestVersioning(ts)
	}
	if ts.conf.azureTests {
		TestSSECTransport(ts)
	}
	TestGatewayIAM(ts)
	TestServer(ts)
}

func TestPosix(ts *TestState) {
	ts.Run(PutObject_overwrite_dir_obj)
	ts.Run(PutObject_overwrite_file_obj)
	ts.Run(PutObject_overwrite_file_obj_with_nested_obj)
	ts.Run(PutObject_dir_obj_with_data)
	ts.Run(PutObject_windows_reserved_names)
	ts.Run(CreateMultipartUpload_dir_obj)
	ts.Run(PutObject_name_too_long)
	ts.Run(HeadObject_name_too_long)
	ts.Run(DeleteObject_name_too_long)
	ts.Run(CopyObject_overwrite_same_dir_object)
	ts.Run(CopyObject_overwrite_same_file_object)
	ts.Run(CompleteMultipartUpload_overwrite_dir_obj)
	if ts.conf.versioningEnabled {
		ts.Run(CompleteMultipartUpload_overwrite_dir_obj_delete_marker)
	}
	ts.Run(ObjectTagging_trailing_slash_counterpart)
	ts.Run(ObjectLock_trailing_slash_counterpart)
	ts.Run(DeleteObject_directory_not_empty)
	ts.Run(PutObject_reserved_key)
	ts.Run(CreateMultipartUpload_reserved_key)
	ts.Run(GetObject_reserved_key)
	ts.Run(CopyObject_reserved_key)
	ts.Run(DeleteObject_reserved_key)
	ts.Run(ListObjectsV2_reserved_prefix)
	ts.Run(PutObject_dot_segment_key)
	ts.Run(PostObject_dot_segment_key)
	ts.Run(DeleteObjects_dot_segment_key)
	ts.Run(CopyObject_dot_segment_copy_source)
	ts.Run(UploadPartCopy_dot_segment_copy_source)
	ts.Run(PutObject_empty_segment_key)
	ts.Run(GetObject_empty_segment_key)
	ts.Run(DeleteObject_empty_segment_key)
	ts.Run(PostObject_empty_segment_key)
	ts.Run(DeleteObjects_empty_segment_key)
	ts.Run(CopyObject_empty_segment_copy_source)
	ts.Run(UploadPartCopy_empty_segment_copy_source)
	if !ts.conf.windowsTests {
		ts.Run(PutObject_race_with_delete)
		ts.Run(PutObject_race_with_sibling_deletes)
		ts.Run(PutObject_race_into_new_dirs)
		ts.Run(CopyObject_race_with_sibling_deletes)
		ts.Run(CompleteMultipartUpload_race_with_sibling_deletes)
		ts.Run(ListObjects_race_with_parent_dir_replaced)
		ts.Run(PutObject_race_with_parent_object_deletes)
		ts.Run(ListObjects_race_with_prefix_removal)
		ts.Run(HeadObject_GetObject_race_with_delete)
		if !ts.conf.sidecarTests {
			ts.Run(GetObject_etag_race_with_put)
			ts.Run(PutObject_race_with_delete_same_key)
		}
		ts.Run(ListObjectsV2_race_with_overwrite)
		ts.Run(DeleteObject_race_with_delete)
		if ts.conf.versioningEnabled {
			ts.Run(PutObject_race_with_sibling_version_deletes)
			ts.Run(DeleteObject_race_with_version_deletes)
		}
	}
	// posix specific versioning tests
	if !ts.conf.versioningEnabled {
		TestVersioningDisabled(ts)
	}
	TestSSECTransport(ts)
}

func TestScoutfs(ts *TestState) {
	TestAuthentication(ts)
	TestPresignedAuthentication(ts)
	TestCreateBucket(ts)
	TestHeadBucket(ts)
	TestListBuckets(ts)
	TestDeleteBucket(ts)
	TestPutBucketOwnershipControls(ts)
	TestGetBucketOwnershipControls(ts)
	TestDeleteBucketOwnershipControls(ts)
	TestPutBucketTagging(ts)
	TestGetBucketTagging(ts)
	TestDeleteBucketTagging(ts)
	TestGetBucketLocation(ts)
	TestPutObject(ts)
	TestHeadObject(ts)
	TestGetObjectAttributes(ts)
	TestGetObject(ts)
	TestListObjects(ts)
	TestListObjectsV2(ts)
	TestListObjectVersions_VD(ts)
	TestDeleteObject(ts)
	TestDeleteObjects(ts)
	TestCopyObject(ts)
	TestPutObjectTagging(ts)
	TestDeleteObjectTagging(ts)
	TestUploadPart(ts)
	TestUploadPartCopy(ts)
	TestListParts(ts)
	TestGetPart(ts)
	TestListMultipartUploads(ts)
	TestAbortMultipartUpload(ts)
	TestPutBucketAcl(ts)
	TestGetBucketAcl(ts)
	TestPutBucketPolicy(ts)
	TestGetBucketPolicy(ts)
	TestDeleteBucketPolicy(ts)
	if ts.conf.sseEnabled {
		TestPutBucketEncryption(ts)
		TestGetBucketEncryption(ts)
		TestDeleteBucketEncryption(ts)
	}
	TestPutObjectLockConfiguration(ts)
	TestGetObjectLockConfiguration(ts)
	TestPutObjectRetention(ts)
	TestGetObjectRetention(ts)
	TestPutObjectLegalHold(ts)
	TestGetObjectLegalHold(ts)
	TestWORMProtection(ts)
	TestAccessControl(ts)

	ts.Run(CreateMultipartUpload_non_existing_bucket)
	ts.Run(CreateMultipartUpload_with_tagging)
	ts.Run(CreateMultipartUpload_with_object_lock)
	ts.Run(CreateMultipartUpload_with_object_lock_not_enabled)
	ts.Run(CreateMultipartUpload_with_object_lock_invalid_retention)
	ts.Run(CreateMultipartUpload_past_retain_until_date)
	ts.Run(CreateMultipartUpload_invalid_legal_hold)
	ts.Run(CreateMultipartUpload_invalid_object_lock_mode)
	ts.Run(CreateMultipartUpload_invalid_checksum_algorithm)
	ts.Run(CreateMultipartUpload_empty_checksum_algorithm_with_checksum_type)
	ts.Run(CreateMultipartUpload_invalid_checksum_type)
	ts.Run(CreateMultipartUpload_valid_algo_type)
	ts.Run(CreateMultipartUpload_success)

	ts.Run(CompletedMultipartUpload_non_existing_bucket)
	ts.Run(CompleteMultipartUpload_upload_id_path_traversal)
	ts.Run(CompleteMultipartUpload_malformed_upload_id)
	ts.Run(CompleteMultipartUpload_incorrect_part_number)
	ts.Run(CompleteMultipartUpload_invalid_part_number)
	ts.Run(CompleteMultipartUpload_invalid_ETag)
	ts.Run(CompleteMultipartUpload_small_upload_size)
	ts.Run(CompleteMultipartUpload_empty_parts)
	ts.Run(CompleteMultipartUpload_missing_part_fields)
	ts.Run(CompleteMultipartUpload_incorrect_parts_order)
	ts.Run(CompleteMultipartUpload_mpu_object_size)
	ts.Run(CompleteMultipartUpload_invalid_checksum_type)
	ts.Run(CompleteMultipartUpload_invalid_checksum_part)
	ts.Run(CompleteMultipartUpload_multiple_checksum_part)
	ts.Run(CompleteMultipartUpload_incorrect_checksum_part)
	ts.Run(CompleteMultipartUpload_different_checksum_part)
	ts.Run(CompleteMultipartUpload_missing_part_checksum)
	ts.Run(CompleteMultipartUpload_multiple_final_checksums)
	ts.Run(CompleteMultipartUpload_invalid_final_checksums)
	ts.Run(CompleteMultipartUpload_checksum_type_mismatch)
	ts.Run(CompleteMultipartUpload_should_ignore_the_final_checksum)
	ts.Run(CompleteMultipartUpload_success)
	ts.Run(CompleteMultipartUpload_racey_success)
	ts.Run(CompleteMultipartUpload_racey_data_integrity)

	// posix/scoutfs specific tests
	ts.Run(PutObject_overwrite_dir_obj)
	ts.Run(PutObject_overwrite_file_obj)
	ts.Run(PutObject_overwrite_file_obj_with_nested_obj)
	ts.Run(PutObject_dir_obj_with_data)
	ts.Run(PutObject_empty_segment_key)
	ts.Run(PutObject_windows_reserved_names)
	ts.Run(CreateMultipartUpload_dir_obj)
	ts.Run(PutObject_name_too_long)
	ts.Run(HeadObject_name_too_long)
	ts.Run(DeleteObject_name_too_long)
	ts.Run(CopyObject_overwrite_same_dir_object)
	ts.Run(CopyObject_overwrite_same_file_object)
	ts.Run(CompleteMultipartUpload_overwrite_dir_obj)
	ts.Run(ObjectTagging_trailing_slash_counterpart)
	ts.Run(ObjectLock_trailing_slash_counterpart)
	ts.Run(DeleteObject_directory_not_empty)
	ts.Run(PutObject_reserved_key)
	ts.Run(CreateMultipartUpload_reserved_key)
	ts.Run(GetObject_reserved_key)
	ts.Run(CopyObject_reserved_key)
	ts.Run(DeleteObject_reserved_key)
	ts.Run(ListObjectsV2_reserved_prefix)
	TestSSECTransport(ts)
}

func TestGatewayIAM(ts *TestState) {
	ts.Run(IAM_user_access_denied)
	ts.Run(IAM_userplus_access_denied)
	ts.Run(IAM_userplus_CreateBucket)
	ts.Run(IAM_admin_ChangeBucketOwner)
	ts.Run(IAM_ChangeBucketOwner_back_to_root)
	ts.Sync(IAM_ListBuckets)
	ts.Run(IAM_ListUsers)
	ts.Run(IAM_CreateBucket_empty_owner_header)
	ts.Run(IAM_CreateBucket_non_existing_user)
	ts.Run(IAM_CreateBucket_success)
	ts.Sync(IAM_concurrent_user_updates)
}

func TestIAMAuth(ts *TestState) {
	ts.Run(IAMAuth_invalid_auth_header)
	ts.Run(IAMAuth_unsupported_signature_version)
	ts.Run(IAMAuth_malformed_component)
	ts.Run(IAMAuth_missing_authorization_component)
	ts.Run(IAMAuth_malformed_credential)
	ts.Run(IAMAuth_credentials_invalid_terminal)
	ts.Run(IAMAuth_credentials_incorrect_service)
	ts.Run(IAMAuth_credentials_incorrect_region)
	ts.Run(IAMAuth_credentials_invalid_date)
	ts.Run(IAMAuth_credentials_future_date)
	ts.Run(IAMAuth_credentials_past_date)
	ts.Run(IAMAuth_credentials_non_existing_access_key)
	ts.Run(IAMAuth_missing_date_header)
	ts.Run(IAMAuth_invalid_date_header)
	ts.Run(IAMAuth_date_mismatch)
	ts.Run(IAMAuth_invalid_sha256_payload_hash_ignored)
	ts.Run(IAMAuth_unsigned_required_header)
	ts.Run(IAMAuth_unsigned_non_required_header)
	ts.Run(IAMAuth_signature_error_incorrect_secret_key)
	ts.Run(IAMAuth_sigv2_not_supported)
	ts.Run(IAMAuth_with_expect_header)
}

func TestIAMQueryAuth(ts *TestState) {
	ts.Run(IAMQueryAuth_success)
	ts.Run(IAMQueryAuth_security_token_not_supported)
	ts.Run(IAMQueryAuth_unsupported_algorithm)
	ts.Run(IAMQueryAuth_ECDSA_not_supported)
	ts.Run(IAMQueryAuth_missing_query_parameters)
	ts.Run(IAMQueryAuth_malformed_credential)
	ts.Run(IAMQueryAuth_credentials_invalid_terminal)
	ts.Run(IAMQueryAuth_credentials_incorrect_service)
	ts.Run(IAMQueryAuth_credentials_incorrect_region)
	ts.Run(IAMQueryAuth_credentials_invalid_date)
	ts.Run(IAMQueryAuth_non_existing_access_key)
	ts.Run(IAMQueryAuth_invalid_date)
	ts.Run(IAMQueryAuth_date_mismatch)
	ts.Run(IAMQueryAuth_unsigned_query_parameter)
	ts.Run(IAMQueryAuth_incorrect_secret_key)
	ts.Run(IAMQueryAuth_invalid_sha256_payload_hash_ignored)
	ts.Run(IAMQueryAuth_with_expect_header)
}

func TestIAMCreateUser(ts *TestState) {
	ts.Run(IAMCreateUser_user_already_exists)
	ts.Run(IAMCreateUser_already_exists_case_insensitive)
	ts.Run(IAMCreateUser_invalid_user_name)
	ts.Run(IAMCreateUser_long_user_name)
	ts.Run(IAMCreateUser_missing_user_name)
	ts.Run(IAMCreateUser_invalid_tag_key)
	ts.Run(IAMCreateUser_invalid_tag_value)
	ts.Run(IAMCreateUser_long_tag_key)
	ts.Run(IAMCreateUser_long_tag_value)
	ts.Run(IAMCreateUser_duplicate_tag_keys)
	ts.Run(IAMCreateUser_success)
	ts.Run(IAMCreateUser_default_path)
	ts.Run(IAMCreateUser_invalid_path)
	ts.Run(IAMCreateUser_long_path)
}

func TestIAMGetUser(ts *TestState) {
	ts.Run(IAMGetUser_long_user_name)
	ts.Run(IAMGetUser_invalid_user_name)
	ts.Run(IAMGetUser_non_existing_user)
	ts.Run(IAMGetUser_success)
	ts.Run(IAMGetUser_root_user)
}

func TestIAMListUsers(ts *TestState) {
	ts.Run(IAMListUsers_invalid_path_prefix)
	ts.Run(IAMListUsers_long_path_prefix)
	ts.Run(IAMListUsers_invalid_max_items)
	ts.Run(IAMListUsers_invalid_max_items_format)
	ts.Run(IAMListUsers_empty_result)
	ts.Run(IAMListUsers_success)
	ts.Run(IAMListUsers_path_prefix)
	ts.Run(IAMListUsers_pagination)
	ts.Run(IAMListUsers_path_prefix_pagination)
}

func TestIAMDeleteUser(ts *TestState) {
	ts.Run(IAMDeleteUser_invalid_user_name)
	ts.Run(IAMDeleteUser_long_user_name)
	ts.Run(IAMDeleteUser_non_existing_user)
	ts.Run(IAMDeleteUser_has_access_keys)
	ts.Run(IAMDeleteUser_success)
}

func TestIAMUpdateUser(ts *TestState) {
	ts.Run(IAMUpdateUser_invalid_user_name)
	ts.Run(IAMUpdateUser_long_user_name)
	ts.Run(IAMUpdateUser_invalid_new_user_name)
	ts.Run(IAMUpdateUser_long_new_user_name)
	ts.Run(IAMUpdateUser_non_existing_user)
	ts.Run(IAMUpdateUser_invalid_new_path)
	ts.Run(IAMUpdateUser_long_new_path)
	ts.Run(IAMUpdateUser_new_user_name_already_exists)
	ts.Run(IAMUpdateUser_success)
}

func TestIAMTagUser(ts *TestState) {
	ts.Run(IAMTagUser_missing_user_name)
	ts.Run(IAMTagUser_invalid_user_name)
	ts.Run(IAMTagUser_user_name_too_long)
	ts.Run(IAMTagUser_missing_tags)
	ts.Run(IAMTagUser_missing_tag_key)
	ts.Run(IAMTagUser_missing_tag_value)
	ts.Run(IAMTagUser_empty_tag_key)
	ts.Run(IAMTagUser_tag_key_too_long)
	ts.Run(IAMTagUser_invalid_tag_key)
	ts.Run(IAMTagUser_tag_value_too_long)
	ts.Run(IAMTagUser_invalid_tag_value)
	ts.Run(IAMTagUser_duplicate_tag_keys)
	ts.Run(IAMTagUser_too_many_tags)
	ts.Run(IAMTagUser_non_existing_user)
	ts.Run(IAMTagUser_tag_limit_exceeded)
	ts.Run(IAMTagUser_success)
	ts.Run(IAMTagUser_overwrites_existing_tag)
}

func TestIAMUntagUser(ts *TestState) {
	ts.Run(IAMUntagUser_missing_user_name)
	ts.Run(IAMUntagUser_invalid_user_name)
	ts.Run(IAMUntagUser_user_name_too_long)
	ts.Run(IAMUntagUser_missing_tag_keys)
	ts.Run(IAMUntagUser_invalid_tag_key)
	ts.Run(IAMUntagUser_too_many_tag_keys)
	ts.Run(IAMUntagUser_non_existing_user)
	ts.Run(IAMUntagUser_success)
	ts.Run(IAMUntagUser_removal_is_idempotent)
	ts.Run(IAMUntagUser_case_insensitive_key)
}

func TestIAMListUserTags(ts *TestState) {
	ts.Run(IAMListUserTags_missing_user_name)
	ts.Run(IAMListUserTags_invalid_user_name)
	ts.Run(IAMListUserTags_user_name_too_long)
	ts.Run(IAMListUserTags_invalid_max_items)
	ts.Run(IAMListUserTags_invalid_max_items_format)
	ts.Run(IAMListUserTags_non_existing_user)
	ts.Run(IAMListUserTags_empty_result)
	ts.Run(IAMListUserTags_success)
	ts.Run(IAMListUserTags_pagination)
}

func TestIAMCreateAccessKey(ts *TestState) {
	ts.Run(IAMCreateAccessKey_missing_user_name)
	ts.Run(IAMCreateAccessKey_empty_user_name)
	ts.Run(IAMCreateAccessKey_infers_caller_user_name)
	ts.Run(IAMCreateAccessKey_invalid_user_name)
	ts.Run(IAMCreateAccessKey_long_user_name)
	ts.Run(IAMCreateAccessKey_non_existing_user)
	ts.Run(IAMCreateAccessKey_limit_exceeded)
	ts.Run(IAMCreateAccessKey_success)
}

func TestIAMUpdateAccessKey(ts *TestState) {
	ts.Run(IAMUpdateAccessKey_missing_user_name)
	ts.Run(IAMUpdateAccessKey_infers_caller_user_name)
	ts.Run(IAMUpdateAccessKey_inferred_user_name_scoped_to_caller)
	ts.Run(IAMUpdateAccessKey_invalid_user_name)
	ts.Run(IAMUpdateAccessKey_long_user_name)
	ts.Run(IAMUpdateAccessKey_missing_access_key_id)
	ts.Run(IAMUpdateAccessKey_access_key_id_too_short)
	ts.Run(IAMUpdateAccessKey_access_key_id_too_long)
	ts.Run(IAMUpdateAccessKey_invalid_access_key_id_chars)
	ts.Run(IAMUpdateAccessKey_missing_status)
	ts.Run(IAMUpdateAccessKey_invalid_status)
	ts.Run(IAMUpdateAccessKey_non_existing_user)
	ts.Run(IAMUpdateAccessKey_non_existing_access_key)
	ts.Run(IAMUpdateAccessKey_success)
}

func TestIAMDeleteAccessKey(ts *TestState) {
	ts.Run(IAMDeleteAccessKey_missing_user_name)
	ts.Run(IAMDeleteAccessKey_infers_caller_user_name)
	ts.Run(IAMDeleteAccessKey_inferred_user_name_scoped_to_caller)
	ts.Run(IAMDeleteAccessKey_invalid_user_name)
	ts.Run(IAMDeleteAccessKey_long_user_name)
	ts.Run(IAMDeleteAccessKey_missing_access_key_id)
	ts.Run(IAMDeleteAccessKey_access_key_id_too_short)
	ts.Run(IAMDeleteAccessKey_access_key_id_too_long)
	ts.Run(IAMDeleteAccessKey_invalid_access_key_id_chars)
	ts.Run(IAMDeleteAccessKey_non_existing_user)
	ts.Run(IAMDeleteAccessKey_non_existing_access_key)
	ts.Run(IAMDeleteAccessKey_success)
}

func TestIAMGetAccessKeyLastUsed(ts *TestState) {
	ts.Run(IAMGetAccessKeyLastUsed_missing_access_key_id)
	ts.Run(IAMGetAccessKeyLastUsed_access_key_id_too_short)
	ts.Run(IAMGetAccessKeyLastUsed_access_key_id_too_long)
	ts.Run(IAMGetAccessKeyLastUsed_invalid_access_key_id_chars)
	ts.Run(IAMGetAccessKeyLastUsed_non_existing_access_key)
	ts.Run(IAMGetAccessKeyLastUsed_success)
}

func TestIAMListAccessKeys(ts *TestState) {
	ts.Run(IAMListAccessKeys_missing_user_name)
	ts.Run(IAMListAccessKeys_infers_caller_user_name)
	ts.Run(IAMListAccessKeys_invalid_user_name)
	ts.Run(IAMListAccessKeys_long_user_name)
	ts.Run(IAMListAccessKeys_invalid_max_items)
	ts.Run(IAMListAccessKeys_invalid_max_items_format)
	ts.Run(IAMListAccessKeys_non_existing_user)
	ts.Run(IAMListAccessKeys_empty_result)
	ts.Run(IAMListAccessKeys_success)
	ts.Run(IAMListAccessKeys_pagination)
}

func TestIAMPutUserPolicy(ts *TestState) {
	ts.Run(IAMPutUserPolicy_missing_user_name)
	ts.Run(IAMPutUserPolicy_missing_policy_name)
	ts.Run(IAMPutUserPolicy_missing_policy_document)
	ts.Run(IAMPutUserPolicy_invalid_policy_name)
	ts.Run(IAMPutUserPolicy_long_policy_name)
	ts.Run(IAMPutUserPolicy_non_ascii_policy_document)
	ts.Run(IAMPutUserPolicy_non_existing_user)
	ts.Run(IAMPutUserPolicy_malformed_policy_document)
	ts.Run(IAMPutUserPolicy_principal_not_allowed)
	ts.Run(IAMPutUserPolicy_limit_exceeded)
	ts.Run(IAMPutUserPolicy_success)
	ts.Run(IAMPutUserPolicy_overwrite_updates_existing)
}

func TestIAMGetUserPolicy(ts *TestState) {
	ts.Run(IAMGetUserPolicy_missing_user_name)
	ts.Run(IAMGetUserPolicy_missing_policy_name)
	ts.Run(IAMGetUserPolicy_non_existing_user)
	ts.Run(IAMGetUserPolicy_non_existing_policy)
	ts.Run(IAMGetUserPolicy_success)
}

func TestIAMDeleteUserPolicy(ts *TestState) {
	ts.Run(IAMDeleteUserPolicy_missing_user_name)
	ts.Run(IAMDeleteUserPolicy_missing_policy_name)
	ts.Run(IAMDeleteUserPolicy_non_existing_user)
	ts.Run(IAMDeleteUserPolicy_non_existing_policy)
	ts.Run(IAMDeleteUserPolicy_success)
	ts.Run(IAMDeleteUserPolicy_blocks_user_deletion)
}

func TestIAMListUserPolicies(ts *TestState) {
	ts.Run(IAMListUserPolicies_missing_user_name)
	ts.Run(IAMListUserPolicies_non_existing_user)
	ts.Run(IAMListUserPolicies_invalid_max_items)
	ts.Run(IAMListUserPolicies_empty_result)
	ts.Run(IAMListUserPolicies_success)
	ts.Run(IAMListUserPolicies_pagination)
}

func TestIAMCreateRole(ts *TestState) {
	ts.Run(IAMCreateRole_missing_role_name)
	ts.Run(IAMCreateRole_invalid_role_name)
	ts.Run(IAMCreateRole_long_role_name)
	ts.Run(IAMCreateRole_already_exists)
	ts.Run(IAMCreateRole_already_exists_case_insensitive)
	ts.Run(IAMCreateRole_invalid_path)
	ts.Run(IAMCreateRole_long_path)
	ts.Run(IAMCreateRole_missing_assume_role_policy_document)
	ts.Run(IAMCreateRole_non_ascii_assume_role_policy_document)
	ts.Run(IAMCreateRole_trust_policy_size_limit_exceeded)
	ts.Run(IAMCreateRole_description_invalid_charset)
	ts.Run(IAMCreateRole_description_too_long)
	ts.Run(IAMCreateRole_max_session_duration_invalid_format)
	ts.Run(IAMCreateRole_max_session_duration_too_low)
	ts.Run(IAMCreateRole_max_session_duration_too_high)
	ts.Run(IAMCreateRole_duplicate_tag_keys)
	ts.Run(IAMCreateRole_success)
	ts.Run(IAMCreateRole_defaults)
	ts.Run(IAMCreateRole_trust_policy_document_grammar)
	ts.Run(IAMCreateRole_trust_policy_aws_principals)
}

func TestIAMGetRole(ts *TestState) {
	ts.Run(IAMGetRole_missing_role_name)
	ts.Run(IAMGetRole_invalid_role_name)
	ts.Run(IAMGetRole_long_role_name)
	ts.Run(IAMGetRole_non_existing_role)
	ts.Run(IAMGetRole_success)
	ts.Run(IAMGetRole_role_last_used_never_used)
}

func TestIAMListRoles(ts *TestState) {
	ts.Run(IAMListRoles_invalid_path_prefix)
	ts.Run(IAMListRoles_long_path_prefix)
	ts.Run(IAMListRoles_invalid_max_items)
	ts.Run(IAMListRoles_invalid_max_items_format)
	ts.Run(IAMListRoles_empty_result)
	ts.Run(IAMListRoles_success)
	ts.Run(IAMListRoles_path_prefix)
	ts.Run(IAMListRoles_pagination)
	ts.Run(IAMListRoles_path_prefix_pagination)
}

func TestIAMDeleteRole(ts *TestState) {
	ts.Run(IAMDeleteRole_missing_role_name)
	ts.Run(IAMDeleteRole_invalid_role_name)
	ts.Run(IAMDeleteRole_long_role_name)
	ts.Run(IAMDeleteRole_non_existing_role)
	ts.Run(IAMDeleteRole_has_policies)
	ts.Run(IAMDeleteRole_success)
}

func TestIAMUpdateAssumeRolePolicy(ts *TestState) {
	ts.Run(IAMUpdateAssumeRolePolicy_missing_role_name)
	ts.Run(IAMUpdateAssumeRolePolicy_missing_policy_document)
	ts.Run(IAMUpdateAssumeRolePolicy_invalid_role_name)
	ts.Run(IAMUpdateAssumeRolePolicy_long_role_name)
	ts.Run(IAMUpdateAssumeRolePolicy_non_existing_role)
	ts.Run(IAMUpdateAssumeRolePolicy_non_ascii_policy_document)
	ts.Run(IAMUpdateAssumeRolePolicy_trust_policy_size_limit_exceeded)
	ts.Run(IAMUpdateAssumeRolePolicy_success)
	ts.Run(IAMUpdateAssumeRolePolicy_trust_policy_document_grammar)
	ts.Run(IAMUpdateAssumeRolePolicy_trust_policy_aws_principals)
}

func TestIAMTagRole(ts *TestState) {
	ts.Run(IAMTagRole_missing_role_name)
	ts.Run(IAMTagRole_invalid_role_name)
	ts.Run(IAMTagRole_role_name_too_long)
	ts.Run(IAMTagRole_missing_tags)
	ts.Run(IAMTagRole_missing_tag_key)
	ts.Run(IAMTagRole_missing_tag_value)
	ts.Run(IAMTagRole_empty_tag_key)
	ts.Run(IAMTagRole_tag_key_too_long)
	ts.Run(IAMTagRole_invalid_tag_key)
	ts.Run(IAMTagRole_tag_value_too_long)
	ts.Run(IAMTagRole_invalid_tag_value)
	ts.Run(IAMTagRole_duplicate_tag_keys)
	ts.Run(IAMTagRole_too_many_tags)
	ts.Run(IAMTagRole_non_existing_role)
	ts.Run(IAMTagRole_tag_limit_exceeded)
	ts.Run(IAMTagRole_success)
	ts.Run(IAMTagRole_overwrites_existing_tag)
	ts.Run(IAMTagRole_isolated_from_same_named_user)
}

func TestIAMUntagRole(ts *TestState) {
	ts.Run(IAMUntagRole_missing_role_name)
	ts.Run(IAMUntagRole_invalid_role_name)
	ts.Run(IAMUntagRole_role_name_too_long)
	ts.Run(IAMUntagRole_missing_tag_keys)
	ts.Run(IAMUntagRole_invalid_tag_key)
	ts.Run(IAMUntagRole_too_many_tag_keys)
	ts.Run(IAMUntagRole_non_existing_role)
	ts.Run(IAMUntagRole_success)
	ts.Run(IAMUntagRole_removal_is_idempotent)
	ts.Run(IAMUntagRole_case_insensitive_key)
	ts.Run(IAMUntagRole_removes_only_named_keys)
}

func TestIAMListRoleTags(ts *TestState) {
	ts.Run(IAMListRoleTags_missing_role_name)
	ts.Run(IAMListRoleTags_invalid_role_name)
	ts.Run(IAMListRoleTags_role_name_too_long)
	ts.Run(IAMListRoleTags_invalid_max_items)
	ts.Run(IAMListRoleTags_invalid_max_items_format)
	ts.Run(IAMListRoleTags_non_existing_role)
	ts.Run(IAMListRoleTags_empty_result)
	ts.Run(IAMListRoleTags_success)
	ts.Run(IAMListRoleTags_pagination)
}

func TestIAMPutRolePolicy(ts *TestState) {
	ts.Run(IAMPutRolePolicy_missing_role_name)
	ts.Run(IAMPutRolePolicy_missing_policy_name)
	ts.Run(IAMPutRolePolicy_missing_policy_document)
	ts.Run(IAMPutRolePolicy_invalid_policy_name)
	ts.Run(IAMPutRolePolicy_long_policy_name)
	ts.Run(IAMPutRolePolicy_non_ascii_policy_document)
	ts.Run(IAMPutRolePolicy_non_existing_role)
	ts.Run(IAMPutRolePolicy_malformed_policy_document)
	ts.Run(IAMPutRolePolicy_principal_not_allowed)
	ts.Run(IAMPutRolePolicy_limit_exceeded)
	ts.Run(IAMPutRolePolicy_success)
	ts.Run(IAMPutRolePolicy_overwrite_updates_existing)
}

func TestIAMGetRolePolicy(ts *TestState) {
	ts.Run(IAMGetRolePolicy_missing_role_name)
	ts.Run(IAMGetRolePolicy_missing_policy_name)
	ts.Run(IAMGetRolePolicy_non_existing_role)
	ts.Run(IAMGetRolePolicy_non_existing_policy)
	ts.Run(IAMGetRolePolicy_success)
}

func TestIAMDeleteRolePolicy(ts *TestState) {
	ts.Run(IAMDeleteRolePolicy_missing_role_name)
	ts.Run(IAMDeleteRolePolicy_missing_policy_name)
	ts.Run(IAMDeleteRolePolicy_non_existing_role)
	ts.Run(IAMDeleteRolePolicy_non_existing_policy)
	ts.Run(IAMDeleteRolePolicy_success)
	ts.Run(IAMDeleteRolePolicy_blocks_role_deletion)
}

func TestIAMListRolePolicies(ts *TestState) {
	ts.Run(IAMListRolePolicies_missing_role_name)
	ts.Run(IAMListRolePolicies_non_existing_role)
	ts.Run(IAMListRolePolicies_invalid_max_items)
	ts.Run(IAMListRolePolicies_empty_result)
	ts.Run(IAMListRolePolicies_success)
	ts.Run(IAMListRolePolicies_pagination)
}

func TestIAMCreateOpenIDConnectProvider(ts *TestState) {
	ts.Run(IAMCreateOpenIDConnectProvider_missing_url)
	ts.Run(IAMCreateOpenIDConnectProvider_invalid_url)
	ts.Run(IAMCreateOpenIDConnectProvider_client_id_too_long)
	ts.Run(IAMCreateOpenIDConnectProvider_too_many_client_ids)
	ts.Run(IAMCreateOpenIDConnectProvider_invalid_thumbprint)
	ts.Run(IAMCreateOpenIDConnectProvider_duplicate_tag_keys)
	ts.Run(IAMCreateOpenIDConnectProvider_already_exists)
	ts.Run(IAMCreateOpenIDConnectProvider_thumbprint_autofetch_communication_error)
	ts.Run(IAMCreateOpenIDConnectProvider_quota_exceeded)
	ts.Run(IAMCreateOpenIDConnectProvider_success)
	ts.Run(IAMCreateOpenIDConnectProvider_defaults)
	ts.Run(IAMCreateOpenIDConnectProvider_ip_literal_host)
	ts.Run(IAMCreateOpenIDConnectProvider_thumbprint_edge_cases)
	ts.Run(IAMCreateOpenIDConnectProvider_trailing_slash_distinct_identity)
}

func TestIAMGetOpenIDConnectProvider(ts *TestState) {
	ts.Run(IAMGetOpenIDConnectProvider_missing_arn)
	ts.Run(IAMGetOpenIDConnectProvider_invalid_arn)
	ts.Run(IAMGetOpenIDConnectProvider_non_existing)
	ts.Run(IAMGetOpenIDConnectProvider_success)
}

func TestIAMListOpenIDConnectProviders(ts *TestState) {
	ts.Run(IAMListOpenIDConnectProviders_success)
}

func TestIAMDeleteOpenIDConnectProvider(ts *TestState) {
	ts.Run(IAMDeleteOpenIDConnectProvider_missing_arn)
	ts.Run(IAMDeleteOpenIDConnectProvider_non_existing)
	ts.Run(IAMDeleteOpenIDConnectProvider_success)
	ts.Run(IAMDeleteOpenIDConnectProvider_not_idempotent)
}

func TestIAMAddClientIDToOpenIDConnectProvider(ts *TestState) {
	ts.Run(IAMAddClientIDToOpenIDConnectProvider_missing_arn)
	ts.Run(IAMAddClientIDToOpenIDConnectProvider_missing_client_id)
	ts.Run(IAMAddClientIDToOpenIDConnectProvider_client_id_too_long)
	ts.Run(IAMAddClientIDToOpenIDConnectProvider_non_existing_provider)
	ts.Run(IAMAddClientIDToOpenIDConnectProvider_limit_exceeded)
	ts.Run(IAMAddClientIDToOpenIDConnectProvider_success)
	ts.Run(IAMAddClientIDToOpenIDConnectProvider_idempotent_duplicate)
}

func TestIAMRemoveClientIDFromOpenIDConnectProvider(ts *TestState) {
	ts.Run(IAMRemoveClientIDFromOpenIDConnectProvider_missing_arn)
	ts.Run(IAMRemoveClientIDFromOpenIDConnectProvider_missing_client_id)
	ts.Run(IAMRemoveClientIDFromOpenIDConnectProvider_client_id_too_long)
	ts.Run(IAMRemoveClientIDFromOpenIDConnectProvider_non_existing_provider)
	ts.Run(IAMRemoveClientIDFromOpenIDConnectProvider_success)
	ts.Run(IAMRemoveClientIDFromOpenIDConnectProvider_idempotent_absent)
}

func TestIAMUpdateOpenIDConnectProviderThumbprint(ts *TestState) {
	ts.Run(IAMUpdateOpenIDConnectProviderThumbprint_missing_arn)
	ts.Run(IAMUpdateOpenIDConnectProviderThumbprint_missing_thumbprint_list)
	ts.Run(IAMUpdateOpenIDConnectProviderThumbprint_too_many_thumbprints)
	ts.Run(IAMUpdateOpenIDConnectProviderThumbprint_wrong_length_thumbprint)
	ts.Run(IAMUpdateOpenIDConnectProviderThumbprint_non_existing_provider)
	ts.Run(IAMUpdateOpenIDConnectProviderThumbprint_success)
	ts.Run(IAMUpdateOpenIDConnectProviderThumbprint_boundary_max_thumbprints)
}

func TestIAMTagOpenIDConnectProvider(ts *TestState) {
	ts.Run(IAMTagOpenIDConnectProvider_missing_arn)
	ts.Run(IAMTagOpenIDConnectProvider_invalid_arn)
	ts.Run(IAMTagOpenIDConnectProvider_missing_tags)
	ts.Run(IAMTagOpenIDConnectProvider_missing_tag_key)
	ts.Run(IAMTagOpenIDConnectProvider_missing_tag_value)
	ts.Run(IAMTagOpenIDConnectProvider_invalid_tags)
	ts.Run(IAMTagOpenIDConnectProvider_duplicate_tag_keys)
	ts.Run(IAMTagOpenIDConnectProvider_too_many_tags)
	ts.Run(IAMTagOpenIDConnectProvider_non_existing_provider)
	ts.Run(IAMTagOpenIDConnectProvider_invalid_tags_precede_lookup)
	ts.Run(IAMTagOpenIDConnectProvider_tag_limit_exceeded)
	ts.Run(IAMTagOpenIDConnectProvider_success)
	ts.Run(IAMTagOpenIDConnectProvider_overwrites_existing_tag)
	ts.Run(IAMTagOpenIDConnectProvider_isolated_per_provider)
}

func TestIAMUntagOpenIDConnectProvider(ts *TestState) {
	ts.Run(IAMUntagOpenIDConnectProvider_missing_arn)
	ts.Run(IAMUntagOpenIDConnectProvider_invalid_arn)
	ts.Run(IAMUntagOpenIDConnectProvider_missing_tag_keys)
	ts.Run(IAMUntagOpenIDConnectProvider_invalid_tag_key)
	ts.Run(IAMUntagOpenIDConnectProvider_too_many_tag_keys)
	ts.Run(IAMUntagOpenIDConnectProvider_non_existing_provider)
	ts.Run(IAMUntagOpenIDConnectProvider_success)
	ts.Run(IAMUntagOpenIDConnectProvider_removal_is_idempotent)
	ts.Run(IAMUntagOpenIDConnectProvider_case_sensitive_key)
	ts.Run(IAMUntagOpenIDConnectProvider_removes_only_named_keys)
}

func TestIAMListOpenIDConnectProviderTags(ts *TestState) {
	ts.Run(IAMListOpenIDConnectProviderTags_missing_arn)
	ts.Run(IAMListOpenIDConnectProviderTags_invalid_arn)
	ts.Run(IAMListOpenIDConnectProviderTags_invalid_max_items)
	ts.Run(IAMListOpenIDConnectProviderTags_invalid_max_items_format)
	ts.Run(IAMListOpenIDConnectProviderTags_non_existing_provider)
	ts.Run(IAMListOpenIDConnectProviderTags_empty_result)
	ts.Run(IAMListOpenIDConnectProviderTags_success)
	ts.Run(IAMListOpenIDConnectProviderTags_pagination)
}

func TestIAMAssumeRole(ts *TestState) {
	ts.Run(IAMAssumeRole_missing_role_arn)
	ts.Run(IAMAssumeRole_missing_role_session_name)
	ts.Run(IAMAssumeRole_malformed_duration)
	ts.Run(IAMAssumeRole_wrong_version_is_invalid_action)
	ts.Run(IAMAssumeRole_incorrect_service_scope)
	ts.Run(IAMAssumeRole_no_auth)
	ts.Run(IAMAssumeRole_unknown_access_key)
	ts.Run(IAMAssumeRole_invalid_credentials)
	ts.Run(IAMAssumeRole_invalid_parameters)
	ts.Run(IAMAssumeRole_unsupported_parameters)
	ts.Run(IAMAssumeRole_root_refused)
	ts.Run(IAMAssumeRole_role_arn_not_an_arn)
	ts.Run(IAMAssumeRole_mfa_not_supported)
	ts.Run(IAMAssumeRole_success)
	ts.Run(IAMAssumeRole_response_wire_shape)
	ts.Run(IAMAssumeRole_session_token_size_fields)
	ts.Run(IAMAssumeRole_minimum_session_token_size)
	ts.Run(IAMAssumeRole_minimum_session_token_size_invalid)
	ts.Run(IAMAssumeRole_presigned_url)
	ts.Run(IAMAssumeRole_unresolved_role_arn)
	ts.Run(IAMAssumeRole_account_trust_requires_identity_policy)
	ts.Run(IAMAssumeRole_direct_trust_needs_no_identity_policy)
	ts.Run(IAMAssumeRole_explicit_deny)
	ts.Run(IAMAssumeRole_trust_statement_must_cover_the_caller)
	ts.Run(IAMAssumeRole_identity_policy_resource_scoping)
	ts.Run(IAMAssumeRole_external_id)
	ts.Run(IAMAssumeRole_role_session_name_condition)
	ts.Run(IAMAssumeRole_trust_policy_principal_conditions)
	ts.Run(IAMAssumeRole_identity_policy_conditions)
	ts.Run(IAMAssumeRole_duration)
	ts.Run(IAMAssumeRole_session_policy)
	ts.Run(IAMAssumeRole_session_policy_documents)
	ts.Run(IAMAssumeRole_error_precedence)
	ts.Run(IAMAssumeRole_role_chaining)
	ts.Run(IAMAssumeRole_role_chaining_session_policy)
	ts.Run(IAMAssumeRole_role_chaining_duration_limit)
	ts.Run(IAMAssumeRole_session_of_deleted_role)
	ts.Run(IAMAssumeRole_trust_policy_update_takes_effect)
	ts.Run(IAMAssumeRole_revoke_older_sessions_control_plane)
	ts.Run(IAMAssumeRole_revoke_older_sessions_chaining_refused)
	ts.Run(IAMAssumeRole_revoke_older_sessions_chained_session_issued_after_cutoff)
}

// TestIAMStatelessSessions covers what is particular to stateless sessions.
// Every test here skips itself unless the IAM service issues them and the
// tests were given its session token keys (--iam-session-token-keys).
func TestIAMStatelessSessions(ts *TestState) {
	ts.Run(IAMStatelessSession_token_carries_the_session)
	ts.Run(IAMStatelessSession_not_capped)
	ts.Run(IAMStatelessSession_expired_token)
	ts.Run(IAMStatelessSession_token_must_be_sealed_by_the_service)
}

func TestIAMAssumeRoleWithWebIdentity(ts *TestState) {
	ts.Run(IAMAssumeRoleWithWebIdentity_missing_role_arn)
	ts.Run(IAMAssumeRoleWithWebIdentity_role_arn_too_short)
	ts.Run(IAMAssumeRoleWithWebIdentity_malformed_duration)
	ts.Run(IAMAssumeRoleWithWebIdentity_wrong_version_is_invalid_action)
	ts.Run(IAMAssumeRoleWithWebIdentity_malformed_token)
	ts.Run(IAMAssumeRoleWithWebIdentity_duration_exceeds_role_max)
	ts.Run(IAMAssumeRoleWithWebIdentity_nonexistent_role)
	ts.Run(IAMAssumeRoleWithWebIdentity_no_matching_principal)
	ts.Run(IAMAssumeRoleWithWebIdentity_no_issuer_match)
	ts.Run(IAMAssumeRoleWithWebIdentity_condition_failed)
	ts.Run(IAMAssumeRoleWithWebIdentity_explicit_deny)
	ts.Run(IAMAssumeRoleWithWebIdentity_audience_not_in_client_id_list)
	ts.Run(IAMAssumeRoleWithWebIdentity_empty_client_id_list)
	ts.Run(IAMAssumeRoleWithWebIdentity_idp_communication_error)
	ts.Run(IAMAssumeRoleWithWebIdentity_role_arn_path_mismatch)
	ts.Run(IAMAssumeRoleWithWebIdentity_policy_arns_rejected)
	ts.Run(IAMAssumeRoleWithWebIdentity_provider_id_rejected)
	ts.Run(IAMAssumeRoleWithWebIdentity_session_policy_too_large)
	ts.Run(IAMAssumeRoleWithWebIdentity_session_policy_invalid)
	ts.Run(IAMAssumeRoleWithWebIdentity_minimum_session_token_size_invalid)
	ts.Run(IAMAssumeRoleWithWebIdentity_oaud_condition_matches)
	ts.Run(IAMAssumeRoleWithWebIdentity_oaud_condition_mismatch)
	ts.Run(IAMAssumeRoleWithWebIdentity_issuer_trailing_slash_mismatch)
	ts.Run(IAMAssumeRoleWithWebIdentity_issuer_scheme_mismatch)
}

func TestIAMGetCallerIdentity(ts *TestState) {
	ts.Run(IAMGetCallerIdentity_root_success)
	ts.Run(IAMGetCallerIdentity_user_success)
	ts.Run(IAMGetCallerIdentity_unknown_access_key)
	ts.Run(IAMGetCallerIdentity_session_of_deleted_role)
	ts.Run(IAMGetCallerIdentity_no_auth)
	ts.Run(IAMGetCallerIdentity_wrong_version_is_invalid_action)
	ts.Run(IAMGetCallerIdentity_incorrect_service_scope)
}

func TestIAMAccessControl(ts *TestState) {
	ts.Run(IAMAccessControl_ImplicitDenyNoMatchingPolicy)
	ts.Run(IAMAccessControl_AllowGrantsMatchingRequest)
	ts.Run(IAMAccessControl_NonMatchingStatementDoesNotGrant)
	ts.Run(IAMAccessControl_ExplicitDenyOverridesAllow)
	ts.Run(IAMAccessControl_MultipleStatementsEvaluatedIndependently)
	ts.Run(IAMAccessControl_MultipleInlinePoliciesCombinedAllow)
	ts.Run(IAMAccessControl_MultipleInlinePoliciesExplicitDenyWins)
	ts.Run(IAMAccessControl_EffectNonMatchingAllowStillImplicitlyDenies)
	ts.Run(IAMAccessControl_EffectNonMatchingDenyDoesNotBlockUnrelatedAllow)
	ts.Run(IAMAccessControl_ActionMatchingVariants)
	ts.Run(IAMAccessControl_ActionAllowOneDenyAnotherByOmission)
	ts.Run(IAMAccessControl_ActionExplicitDenySubsetOfWildcardAllow)
	ts.Run(IAMAccessControl_NotActionAllowGrantsEverythingExceptExcluded)
	ts.Run(IAMAccessControl_NotActionDenyBlocksEverythingExceptExcluded)
	ts.Run(IAMAccessControl_ResourceMatchingVariants)
	ts.Run(IAMAccessControl_ResourceOneAllowedOneDeniedSameAction)
	ts.Run(IAMAccessControl_ResourceWildcardRequiredForListAction)
	ts.Run(IAMAccessControl_ResourceExplicitDenyOverridesBroaderAllow)
	ts.Run(IAMAccessControl_NotResourceExcludesTarget)
	ts.Run(IAMAccessControl_NotResourceMultipleExcludedResources)
	ts.Run(IAMAccessControl_NotResourceWildcardExclusion)
	ts.Run(IAMAccessControl_ConditionStringOperators)
	ts.Run(IAMAccessControl_ConditionStringMultipleExpectedValuesOR)
	ts.Run(IAMAccessControl_ConditionArnOperators)
	ts.Run(IAMAccessControl_ConditionIpAddressRealSourceIp)
	ts.Run(IAMAccessControl_ConditionIpAddressExplicitDenyOverridesBroaderAllow)
	ts.Run(IAMAccessControl_ConditionMultipleContextKeysANDed)
	ts.Run(IAMAccessControl_ConditionAllowMatchesDenyConditionDoesNotApply)
	ts.Run(IAMAccessControl_ConditionAllowAndDenyBothMatchDenyWins)
	ts.Run(IAMAccessControl_ConditionOneFailedConditionVoidsStatement)
	ts.Run(IAMAccessControl_ConditionNullPrincipalTag)
	ts.Run(IAMAccessControl_ConditionIfExistsPrincipalTag)
	ts.Run(IAMAccessControl_ConditionResourceTagOnTarget)
	ts.Run(IAMAccessControl_ConditionRequestTagOnCreateUser)
	ts.Run(IAMAccessControl_ConditionCurrentTimeBroadWindow)
	ts.Run(IAMAccessControl_ConditionNumericOperators)
	ts.Run(IAMAccessControl_ConditionDateOperators)
	ts.Run(IAMAccessControl_ConditionBoolOperator)
	ts.Run(IAMAccessControl_ConditionNullOperatorClaim)
	ts.Run(IAMAccessControl_ConditionBinaryEqualsOperator)
	ts.Run(IAMAccessControl_ConditionForAnyValueOperator)
	ts.Run(IAMAccessControl_ConditionForAllValuesOperator)
	ts.Run(IAMAccessControl_ConditionIfExistsTrustClaim)
	ts.Run(IAMAccessControl_ConditionMultipleOperatorBlocksANDedTrust)
	ts.Run(IAMAccessControl_TrustPolicyFederatedExactMatchAllowed)
	ts.Run(IAMAccessControl_TrustPolicyFederatedWrongProviderDenied)
	ts.Run(IAMAccessControl_TrustPolicyFederatedArrayMatchesAny)
	ts.Run(IAMAccessControl_TrustPolicyNonFederatedPrincipalsIgnored)
	ts.Run(IAMAccessControl_TrustPolicyStringEqualsSubjectExactAllowed)
	ts.Run(IAMAccessControl_TrustPolicyStringEqualsSubjectMismatchDenied)
	ts.Run(IAMAccessControl_TrustPolicyStringLikeBranchWildcardAllowed)
	ts.Run(IAMAccessControl_TrustPolicyStringLikeTagSubjectDenied)
	ts.Run(IAMAccessControl_TrustPolicyAudienceCorrectAllowed)
	ts.Run(IAMAccessControl_TrustPolicyAudienceIncorrectDenied)
	ts.Run(IAMAccessControl_TrustPolicyMultipleAudiencesArrayAllowed)
	ts.Run(IAMAccessControl_TrustPolicyAudienceAndSubjectBothMustMatch)
	ts.Run(IAMAccessControl_TrustPolicyExplicitDenyStatement)
	ts.Run(IAMAccessControl_TrustPolicyMultipleStatementsSecondGrants)
	ts.Run(IAMAccessControl_TrustPolicyMissingRequiredClaimDenied)
	ts.Run(IAMAccessControl_UserInlinePolicyWorkflow)
	ts.Run(IAMAccessControl_UserPathScopedResourceGrantsOnlyMatchingPath)
	ts.Run(IAMAccessControl_RolePermissionPolicyDoesNotAffectAssumptionDecision)
	ts.Run(IAMAccessControl_RoleTrustDenialIndependentOfPermissionPolicy)
	ts.Run(IAMAccessControl_CrossIdentity_UnrelatedRoleCannotBeAssumedViaWrongIssuer)
	ts.Run(IAMAccessControl_CrossIdentity_AssumeRoleWithWebIdentityHasNoCallerIdentityCheck)
}

func TestS3IAMAccessControl(ts *TestState) {
	ts.Run(S3IAMAccessControl_no_policy_denies)
	ts.Run(S3IAMAccessControl_root_bypasses_policies)
	ts.Run(S3IAMAccessControl_identity_policy_allows_without_bucket_policy)
	ts.Run(S3IAMAccessControl_identity_policy_action_wildcards)
	ts.Run(S3IAMAccessControl_identity_policy_resource_scoping)
	ts.Run(S3IAMAccessControl_identity_policy_bucket_vs_object_arn)
	ts.Run(S3IAMAccessControl_post_object_identity_policy_resource_scoping)
	ts.Run(S3IAMAccessControl_post_object_tagging_identity_policy)
	ts.Run(S3IAMAccessControl_post_object_lock_identity_policy)
	ts.Run(S3IAMAccessControl_identity_policy_not_action_and_not_resource)
	ts.Run(S3IAMAccessControl_identity_policy_explicit_deny_wins)
	ts.Run(S3IAMAccessControl_multiple_inline_policies_combine)
	ts.Run(S3IAMAccessControl_bucket_policy_allows_without_identity_policy)
	ts.Run(S3IAMAccessControl_bucket_policy_explicit_deny)
	ts.Run(S3IAMAccessControl_policy_combinations)
	ts.Run(S3IAMAccessControl_copy_object_requires_both_sides)
	ts.Run(S3IAMAccessControl_put_object_tagging_split_sources)
	ts.Run(S3IAMAccessControl_copy_object_tagging_split_sources)
	ts.Run(S3IAMAccessControl_create_multipart_upload_tagging_split_sources)
	ts.Run(S3IAMAccessControl_post_object_tagging_split_sources)
	ts.Run(S3IAMAccessControl_put_object_lock_split_sources)
	ts.Run(S3IAMAccessControl_get_object_attributes_split_sources)
	ts.Run(S3IAMAccessControl_get_object_attributes_missing_object)
	ts.Run(S3IAMAccessControl_create_bucket)
	ts.Run(S3IAMAccessControl_list_buckets)
	ts.Run(S3IAMAccessControl_governance_bypass_sources)
	ts.Run(S3IAMAccessControl_governance_without_bypass_header)
	ts.Run(S3IAMAccessControl_compliance_mode_not_bypassable)
	ts.Run(S3IAMAccessControl_delete_objects_authorizes_each_key)
	ts.Run(S3IAMAccessControl_delete_objects_version_needs_separate_permission)
	ts.Run(S3IAMAccessControl_delete_objects_bucket_policy_deny_per_key)
	ts.Run(S3IAMAccessControl_delete_objects_deny_across_versioned_split)
	ts.Run(S3IAMAccessControl_governance_bypass_delete_objects)
	ts.Run(DeleteObjects_iam_mixed_denials_and_success)
	ts.Run(DeleteObjects_iam_all_access_denied)
	ts.Run(DeleteObjects_iam_all_locked)
	ts.Run(S3IAMAccessControl_retention_extension_needs_no_bypass)
	ts.Run(S3IAMAccessControl_governance_bypass_put_object_retention)
	ts.Run(S3IAMAccessControl_retention_shortening_needs_bypass)
	ts.Run(S3IAMAccessControl_condition_source_ip)
	ts.Run(S3IAMAccessControl_condition_negated_operator_needs_context)
	ts.Run(S3IAMAccessControl_condition_request_keys)
	ts.Run(S3IAMAccessControl_condition_identity_keys)
	ts.Run(S3IAMAccessControl_condition_principal_tag)
	ts.Run(S3IAMAccessControl_condition_on_deny_statement)
	ts.Run(S3IAMAccessControl_condition_multiple_keys_anded)
	ts.Run(S3IAMAccessControl_condition_if_none_match_required)
	ts.Run(S3IAMAccessControl_condition_conditional_write_values)
	ts.Run(S3IAMAccessControl_condition_if_match_delete_object)
	ts.Run(S3IAMAccessControl_condition_if_match_versioned_delete)
	ts.Run(S3IAMAccessControl_condition_conditional_write_keys_ignore_reads)
	ts.Run(S3IAMAccessControl_condition_conditional_write_keys_cover_copies)
	ts.Run(S3IAMAccessControl_condition_if_match_bucket_level_write)
	ts.Run(S3IAMAccessControl_condition_if_match_ignores_delete_objects)
	ts.Run(S3IAMAccessControl_condition_signature_keys)
	if ts.conf.sseEnabled {
		ts.Run(S3IAMAccessControl_condition_encryption_keys)
	}
	ts.Run(S3IAMAccessControl_inactive_and_deleted_credentials)
	ts.Run(S3IAMAccessControl_access_key_last_used_records_s3)
	ts.Run(S3IAMPrincipal_accepted_forms)
	ts.Run(S3IAMPrincipal_rejected_forms)
	ts.Run(S3IAMPrincipal_empty_forms)
	ts.Run(S3IAMPrincipal_user_arn_names_only_that_user)
	ts.Run(S3IAMPrincipal_pathed_user_arn)
	ts.Run(S3IAMPrincipal_account_delegates_but_does_not_grant)
	ts.Run(S3IAMPrincipal_role_arn_does_not_match_a_user)
	ts.Run(S3IAMPrincipal_deleted_user_arn_rejected)
	ts.Run(S3IAMPrincipal_wildcard_grants_everyone)
	ts.Run(S3IAMSession_role_policy_allows)
	ts.Run(S3IAMSession_role_without_policy_denied)
	ts.Run(S3IAMSession_role_policy_explicit_deny_wins)
	ts.Run(S3IAMSession_role_policy_resource_scoped)
	ts.Run(S3IAMSession_session_policy_narrows_role)
	ts.Run(S3IAMSession_session_policy_cannot_widen_role)
	ts.Run(S3IAMSession_session_policy_explicit_deny_overrides_role)
	ts.Run(S3IAMSession_role_policy_deny_overrides_session_allow)
	ts.Run(S3IAMSession_session_policy_without_role_policy_denied)
	ts.Run(S3IAMSession_session_policy_scopes_to_prefix)
	ts.Run(S3IAMSession_bucket_policy_allows_without_role_policy)
	ts.Run(S3IAMSession_bucket_policy_role_arn_covers_every_session)
	ts.Run(S3IAMSession_bucket_policy_names_one_session)
	ts.Run(S3IAMSession_bucket_policy_account_delegates)
	ts.Run(S3IAMSession_bucket_policy_session_principal_forms)
	ts.Run(S3IAMSession_session_policy_filters_bucket_policy_grant)
	ts.Run(S3IAMSession_bucket_policy_deny_overrides_role_allow)
	ts.Run(S3IAMSession_missing_and_wrong_security_token)
	ts.Run(S3IAMSession_presigned_url_with_session_credentials)
	ts.Run(S3IAMSession_padded_session_token)
	ts.Run(S3IAMSession_deleted_role_invalidates_session)
	ts.Run(S3IAMSession_chained_session_outlives_source_role)
	ts.Run(S3IAMSession_revoke_older_sessions_role_policy)
	ts.Run(S3IAMSession_revoke_older_sessions_long_term_user_unaffected)
	ts.Run(S3IAMSession_revoke_older_sessions_bucket_policy)
	ts.Run(S3IAMSession_create_bucket_via_role_policy)
	ts.Run(S3IAMSession_governance_bypass_via_role_policy)
	ts.Run(S3IAMSession_delete_objects_authorizes_each_key)
	ts.Run(S3IAMSession_condition_identity_keys)
	ts.Run(S3IAMSession_get_caller_identity_matches_s3_principal)
	ts.Run(S3IAMSession_GetRole_role_last_used_recorded)
	ts.Run(S3IAMSession_role_last_used_records_s3)
	ts.Run(S3IAMStatelessSession_header_presigned_and_post)
	ts.Run(S3IAMStatelessSession_expired_token)
	ts.Run(S3IAMStatelessSession_token_must_be_sealed_by_the_service)
}

// TestS3IAMSessionAccessControl is the one group the OIDC workflow runs, so
// it carries the tests that need a real, signed ID token: the ones that mint
// their session with AssumeRoleWithWebIdentity. Every test here skips itself
// outside a job that can mint a token. Sessions minted with AssumeRole need
// no identity provider, and their tests run with TestS3IAMAccessControl.
func TestS3IAMSessionAccessControl(ts *TestState) {
	ts.Run(S3IAMSession_AssumeRoleWithWebIdentity_github_oidc_live)
	ts.Run(S3IAMSession_web_identity_session_on_s3)
}

func TestIAM(ts *TestState) {
	TestIAMAuth(ts)
	TestIAMQueryAuth(ts)
	TestIAMCreateUser(ts)
	TestIAMGetUser(ts)
	TestIAMListUsers(ts)
	TestIAMDeleteUser(ts)
	TestIAMUpdateUser(ts)
	TestIAMTagUser(ts)
	TestIAMUntagUser(ts)
	TestIAMListUserTags(ts)
	TestIAMCreateAccessKey(ts)
	TestIAMUpdateAccessKey(ts)
	TestIAMDeleteAccessKey(ts)
	TestIAMGetAccessKeyLastUsed(ts)
	TestIAMListAccessKeys(ts)
	TestIAMPutUserPolicy(ts)
	TestIAMGetUserPolicy(ts)
	TestIAMDeleteUserPolicy(ts)
	TestIAMListUserPolicies(ts)
	TestIAMCreateRole(ts)
	TestIAMGetRole(ts)
	TestIAMListRoles(ts)
	TestIAMDeleteRole(ts)
	TestIAMUpdateAssumeRolePolicy(ts)
	TestIAMTagRole(ts)
	TestIAMUntagRole(ts)
	TestIAMListRoleTags(ts)
	TestIAMPutRolePolicy(ts)
	TestIAMGetRolePolicy(ts)
	TestIAMDeleteRolePolicy(ts)
	TestIAMListRolePolicies(ts)
	TestIAMCreateOpenIDConnectProvider(ts)
	TestIAMGetOpenIDConnectProvider(ts)
	TestIAMListOpenIDConnectProviders(ts)
	TestIAMDeleteOpenIDConnectProvider(ts)
	TestIAMAddClientIDToOpenIDConnectProvider(ts)
	TestIAMRemoveClientIDFromOpenIDConnectProvider(ts)
	TestIAMUpdateOpenIDConnectProviderThumbprint(ts)
	TestIAMTagOpenIDConnectProvider(ts)
	TestIAMUntagOpenIDConnectProvider(ts)
	TestIAMListOpenIDConnectProviderTags(ts)
	TestIAMAssumeRole(ts)
	TestIAMStatelessSessions(ts)
	TestIAMAssumeRoleWithWebIdentity(ts)
	TestIAMGetCallerIdentity(ts)
	TestIAMAccessControl(ts)
}

func TestAccessControl(ts *TestState) {
	ts.Run(AccessControl_default_ACL_user_access_denied)
	ts.Run(AccessControl_default_ACL_userplus_access_denied)
	ts.Run(AccessControl_default_ACL_admin_successful_access)
	ts.Run(AccessControl_bucket_resource_single_action)
	ts.Run(AccessControl_bucket_resource_all_action)
	ts.Run(AccessControl_single_object_resource_actions)
	ts.Run(AccessControl_multi_statement_policy)
	ts.Run(AccessControl_bucket_ownership_to_user)
	ts.Run(AccessControl_root_PutBucketAcl)
	ts.Run(AccessControl_user_PutBucketAcl_with_policy_access)
	ts.Run(AccessControl_copy_object_with_starting_slash_for_user)
	ts.Run(AccessControl_UploadPartCopy_malformed_upload_id_without_source_access)
	// UploadPartCopy maps to Azure StageBlockFromURL, which Azurite does
	// not implement.
	if !ts.conf.azureTests {
		ts.Run(AccessControl_copy_source_version_id_explicit_deny)
	}
	if ts.conf.versioningEnabled {
		ts.Run(AccessControl_copy_source_version_needs_get_object_version)
	}
	ts.Run(AccessControl_multipart_malformed_upload_id_without_access)
	ts.Run(AccessControl_PutObject_with_tagging_policy)
	ts.Run(AccessControl_PutObject_with_legal_hold_policy)
	ts.Run(AccessControl_PutObject_with_retention_policy)
	ts.Run(AccessControl_CreateMultipartUpload_with_tagging_policy)
	ts.Run(AccessControl_CreateMultipartUpload_with_legal_hold_policy)
	ts.Run(AccessControl_CreateMultipartUpload_with_retention_policy)
	ts.Run(AccessControl_CopyObject_with_tagging_policy)
	ts.Run(AccessControl_CopyObject_with_legal_hold_policy)
	ts.Run(AccessControl_CopyObject_with_retention_policy)
	ts.Run(AccessControl_GetObjectAttributes_policy)
	ts.Run(AccessControl_GetObjectAttributes_missing_object)
	if !ts.conf.azureTests {
		ts.Run(AccessControl_dot_segment_key_rejected_before_policy)
	}
	ts.Run(AccessControl_bucket_policy_condition_ip_allow)
	ts.Run(AccessControl_bucket_policy_condition_ip_deny_no_match)
	ts.Run(AccessControl_bucket_policy_condition_not_ip_address_allow)
	ts.Run(AccessControl_bucket_policy_condition_not_ip_address_deny)
	ts.Run(AccessControl_bucket_policy_condition_explicit_deny_overrides_allow)
	ts.Run(AccessControl_bucket_policy_condition_s3_prefix)
	ts.Run(AccessControl_bucket_policy_condition_string_operators)
	ts.Run(AccessControl_bucket_policy_condition_numeric_operators)
	ts.Run(AccessControl_bucket_policy_condition_date_operators)
	ts.Run(AccessControl_bucket_policy_condition_bool_operator)
	ts.Run(AccessControl_bucket_policy_condition_binary_operator)
	ts.Run(AccessControl_bucket_policy_condition_null_operator)
	ts.Run(AccessControl_bucket_policy_condition_if_none_match_required)
	ts.Run(AccessControl_bucket_policy_condition_if_none_match_copy)
	ts.Run(AccessControl_bucket_policy_condition_if_none_match_value)
	ts.Run(AccessControl_bucket_policy_condition_if_match_value)
	ts.Run(AccessControl_bucket_policy_condition_if_match_delete_object)
	ts.Run(AccessControl_bucket_policy_condition_if_match_versioned_delete)
	ts.Run(AccessControl_bucket_policy_condition_s3_authType_deny)
	ts.Run(AccessControl_bucket_policy_condition_s3_authType_values)
	ts.Run(AccessControl_bucket_policy_condition_s3_signatureAge)
	ts.Run(AccessControl_owner_deny_only_policy_keeps_access)
	ts.Run(AccessControl_owner_policy_lockout_protection)
	ts.Run(AccessControl_acl_grant_with_bucket_policy)
	ts.Run(AccessControl_acl_grant_excludes_bucket_configuration)
}

func TestPublicBuckets(ts *TestState) {
	ts.Run(PublicBucket_default_private_bucket)
	ts.Run(PublicBucket_public_bucket_policy)
	if !ts.conf.versioningEnabled {
		// This test targets gateway actions when bucket grants
		// public access to object operations: no specific
		// bucket versioning operations. As object version cleanup
		// is hard to perform, run the test only on the versioning-disabled
		// gateway instance
		ts.Run(PublicBucket_public_object_policy)
	}
	ts.Run(PublicBucket_public_acl)
	ts.Run(PublicBucket_policy_deny_overrides_public_acl)
	ts.Run(PublicBucket_post_object_policy)
	ts.Run(PublicBucket_post_object_policy_deny_overrides_public_acl)
	ts.Run(PublicBucket_bucket_policy_condition_signature_keys)
	ts.Run(PublicBucket_signed_streaming_payload)
	ts.Run(PublicBucket_incorrect_sha256_hash)
	ts.Run(PublicBucket_put_object_tagging)
	ts.Run(PublicBucket_put_object_tagging_public_acl)
	ts.Run(PublicBucket_put_object_lock)
	ts.Run(PublicBucket_put_object_lock_missing_bucket_lock)
	ts.Run(PublicBucket_put_object_default_retention)
	ts.Run(PublicBucket_upload_part_object_lock)
	ts.Run(PublicBucket_post_object_tagging)
	ts.Run(PublicBucket_post_object_lock)
	ts.Run(PublicBucket_get_object_attributes)
	if ts.conf.sseEnabled {
		ts.Run(PublicBucket_sse_kms)
		ts.Run(PublicBucket_sse_policy_conditions)
	}
	if ts.conf.versioningEnabled {
		ts.Run(PublicBucket_object_version_actions)
		ts.Run(PublicBucket_object_version_actions_public_acl)
	}
}

func TestVersioning(ts *TestState) {
	// PutBucketVersioning action
	ts.Run(PutBucketVersioning_non_existing_bucket)
	ts.Run(PutBucketVersioning_invalid_status)
	ts.Run(PutBucketVersioning_success_enabled)
	ts.Run(PutBucketVersioning_success_suspended)
	ts.Run(PutBucketVersioning_body_size_limit)
	// GetBucketVersioning action
	ts.Run(GetBucketVersioning_non_existing_bucket)
	ts.Run(GetBucketVersioning_empty_response)
	ts.Run(GetBucketVersioning_success)
	ts.Run(GetBucketVersioning_non_owner_access_denied)
	ts.Run(GetBucketVersioning_with_policy_access)
	ts.Run(GetBucketVersioning_acl_grant_access_denied)
	// DeleteBucket action
	ts.Run(Versioning_DeleteBucket_not_empty)
	// PutObject action
	ts.Run(Versioning_PutObject_suspended_null_versionId_obj)
	ts.Run(Versioning_PutObject_null_versionId_obj)
	ts.Run(Versioning_PutObject_overwrite_null_versionId_obj)
	ts.Run(Versioning_PutObject_success)
	ts.Run(Versioning_PutObject_dir_object_new_version_resets_attributes)
	ts.Run(Versioning_PutObject_new_version_resets_attributes)
	ts.Run(Versioning_PutObject_over_delete_marker_resets_attributes)
	ts.Run(Versioning_PutObject_suspended_null_version_resets_attributes)
	ts.Run(Versioning_PutObject_conditional_writes_over_delete_marker)
	// CopyObject action
	ts.Run(Versioning_CopyObject_invalid_versionId)
	ts.Run(Versioning_CopyObject_encoded_versionid_separator_stays_in_key)
	ts.Run(Versioning_CopyObject_success)
	ts.Run(Versioning_CopyObject_non_existing_version_id)
	ts.Run(Versioning_CopyObject_from_an_object_version)
	ts.Run(Versioning_CopyObject_from_a_delete_marker)
	ts.Run(Versioning_CopyObject_to_itself)
	ts.Run(Versioning_CopyObject_to_itself_from_the_current_version)
	ts.Run(Versioning_CopyObject_conditional_writes)
	ts.Run(Versioning_CopyObject_special_chars)
	// HeadObject action
	ts.Run(Versioning_HeadObject_invalid_versionId)
	if !ts.conf.windowsTests {
		ts.Run(Versioning_HeadObject_non_existing_object_version)
	}
	ts.Run(Versioning_HeadObject_invalid_parent)
	ts.Run(Versioning_HeadObject_success)
	ts.Run(Versioning_not_modified_version_id)
	ts.Run(Versioning_HeadObject_dir_object_versions)
	ts.Run(Versioning_HeadObject_without_versionId)
	ts.Run(Versioning_HeadObject_null_version_without_versionId)
	ts.Run(Versioning_HeadObject_null_versionId_obj)
	ts.Run(Versioning_HeadObject_delete_marker)
	// GetObject action
	ts.Run(Versioning_GetObject_invalid_versionId)
	ts.Run(Versioning_GetObject_non_existing_object_version)
	ts.Run(Versioning_GetObject_success)
	ts.Run(Versioning_GetObject_delete_marker_without_versionId)
	ts.Run(Versioning_GetObject_delete_marker)
	ts.Run(Versioning_GetHeadObject_delete_marker_request_options)
	ts.Run(Versioning_GetHeadObject_null_delete_marker)
	ts.Run(Versioning_GetObject_null_versionId_obj)
	ts.Run(Versioning_GetObject_null_version_without_versionId)
	ts.Run(Versioning_unversioned_bucket_omits_versionId)
	// object tagging actions
	ts.Run(Versioning_PutObjectTagging_invalid_versionId)
	ts.Run(Versioning_PutObjectTagging_non_existing_object_version)
	ts.Run(Versioning_PutGetDeleteObjectTagging_delete_marker)
	ts.Run(Versioning_GetObjectTagging_invalid_versionId)
	ts.Run(Versioning_GetObjectTagging_non_existing_object_version)
	ts.Run(Versioning_DeleteObjectTagging_invalid_versionId)
	ts.Run(Versioning_DeleteObjectTagging_non_existing_object_version)
	ts.Run(Versioning_PutGetDeleteObjectTagging_success)
	ts.Run(Versioning_ObjectTagging_trailing_slash_counterpart)
	// GetObjectAttributes action
	ts.Run(Versioning_GetObjectAttributes_invalid_versionId)
	ts.Run(Versioning_GetObjectAttributes_object_version)
	ts.Run(Versioning_GetObjectAttributes_delete_marker)
	// DeleteObject actions
	ts.Run(Versioning_DeleteObject_invalid_versionId)
	ts.Run(Versioning_DeleteObject_delete_object_version)
	ts.Run(Versioning_DeleteObject_dir_object_latest_version)
	ts.Run(Versioning_DeleteObject_latest_version_with_null_version)
	ts.Run(Versioning_DeleteObject_latest_version_null_version_order)
	ts.Run(Versioning_DeleteObject_promoted_version_attributes)
	ts.Run(Versioning_DeleteObject_promoted_version_last_modified)
	ts.Run(Versioning_DeleteObject_delete_marker_last_modified)
	ts.Run(Versioning_DeleteObject_delete_marker_hidden_version)
	ts.Run(Versioning_DeleteObject_delete_marker_in_flight_read)
	ts.Run(Versioning_DeleteObject_non_existing_object)
	ts.Run(Versioning_DeleteObject_implicit_dir)
	ts.Run(Versioning_DeleteObject_trailing_slash_counterpart)
	if !ts.conf.windowsTests {
		ts.Run(Versioning_DeleteObject_delete_a_delete_marker)
		ts.Run(Versioning_DeleteObject_dir_object_with_children)
		ts.Run(Versioning_DeleteObject_already_deleted_version)
		ts.Run(Versioning_DeleteObjects_already_deleted_version)
	}
	ts.Run(Versioning_Delete_null_versionId_object)
	ts.Run(Versioning_DeleteObject_nested_dir_object)
	ts.Run(Versioning_DeleteObject_non_existing_objects)
	ts.Run(Versioning_DeleteObject_suspended)
	ts.Run(Versioning_DeleteObject_never_versioned_bucket)
	ts.Run(Versioning_DeleteObject_conditional_delete_marker)
	ts.Run(Versioning_DeleteObjects_success)
	ts.Run(Versioning_DeleteObjects_delete_deleteMarkers)
	ts.Run(Versioning_DeleteObjects_never_versioned_bucket)
	ts.Run(Versioning_DeleteObjects_conditional)
	// ListObjectVersions
	ts.Run(ListObjectVersions_non_existing_bucket)
	ts.Run(ListObjectVersions_negative_max_keys)
	ts.Run(ListObjectVersions_max_keys_0)
	ts.Run(ListObjectVersions_list_single_object_versions)
	ts.Run(ListObjectVersions_list_multiple_object_versions)
	ts.Run(ListObjectVersions_dir_object_with_children)
	ts.Run(ListObjectVersions_multiple_object_versions_truncated)
	ts.Run(ListObjectVersions_with_delete_markers)
	ts.Run(ListObjectVersions_containing_null_versionId_obj)
	ts.Run(ListObjectVersions_paginate_null_version)
	ts.Run(ListObjectVersions_key_marker)
	ts.Run(ListObjectVersions_paginate)
	ts.Run(ListObjectVersions_single_null_versionId_object)
	ts.Run(ListObjectVersions_checksum)
	ts.Run(ListObjectVersions_url_encoding)
	if ts.conf.sseEnabled {
		ts.Run(ListObjectVersions_sse)
		ts.Run(Versioning_GetObject_sse_versions)
		ts.Run(Versioning_CopyObject_sse_from_version)
	}
	// Multipart upload
	ts.Run(Versioning_Multipart_Upload_success)
	ts.Run(Versioning_Multipart_Upload_overwrite_an_object)
	ts.Run(Versioning_Multipart_Upload_suspended_overwrite_versioned_object)
	ts.Run(Versioning_Multipart_Upload_overwrite_keeps_previous_version_metadata)
	ts.Run(Versioning_Multipart_Upload_conditional_writes_over_delete_marker)
	ts.Run(Versioning_Multipart_Upload_already_completed)
	ts.Run(Versioning_UploadPartCopy_invalid_versionId)
	ts.Run(Versioning_UploadPartCopy_encoded_versionid_separator_stays_in_key)
	ts.Run(Versioning_UploadPartCopy_non_existing_versionId)
	ts.Run(Versioning_UploadPartCopy_from_an_object_version)
	ts.Run(Versioning_UploadPartCopy_from_a_delete_marker)
	// Object lock configuration
	ts.Run(Versioning_object_lock_not_enabled_on_bucket_creation)
	ts.Run(Versioning_Enable_object_lock)
	ts.Run(Versioning_status_switch_to_suspended_with_object_lock)
	ts.Run(Versioning_status_switch_to_suspended_with_object_lock_enabled_later)
	// Object-Lock Retention
	ts.Run(Versioning_PutObjectRetention_invalid_versionId)
	ts.Run(Versioning_PutObjectRetention_non_existing_object_version)
	ts.Run(Versioning_GetObjectRetention_invalid_versionId)
	ts.Run(Versioning_GetObjectRetention_non_existing_object_version)
	ts.Run(Versioning_Put_GetObjectRetention_delete_marker)
	ts.Run(Versioning_Put_GetObjectRetention_success)
	// Object-Lock Legal hold
	ts.Run(Versioning_PutObjectLegalHold_invalid_versionId)
	ts.Run(Versioning_PutObjectLegalHold_non_existing_object_version)
	ts.Run(Versioning_GetObjectLegalHold_invalid_versionId)
	ts.Run(Versioning_GetObjectLegalHold_non_existing_object_version)
	ts.Run(Versioning_PutGetObjectLegalHold_delete_marker)
	ts.Run(Versioning_Put_GetObjectLegalHold_success)
	// WORM protection
	ts.Run(Versioning_WORM_obj_version_locked_with_legal_hold)
	ts.Run(Versioning_WORM_dir_object_lock_headers)
	ts.Run(Versioning_WORM_obj_version_locked_with_governance_retention)
	ts.Run(Versioning_WORM_obj_version_locked_with_compliance_retention)
	ts.Run(Versioning_WORM_delete_marker_locked_object_legal_hold)
	ts.Run(Versioning_WORM_delete_marker_locked_object_governance_retention)
	ts.Run(Versioning_WORM_delete_marker_locked_object_compliance_retention)
	ts.Run(Versioning_WORM_PutObject_overwrite_locked_object)
	ts.Run(Versioning_WORM_CopyObject_overwrite_locked_object)
	ts.Run(Versioning_WORM_CopyObject_to_itself_locked_object)
	ts.Run(Versioning_WORM_CompleteMultipartUpload_overwrite_locked_object)
	if !ts.conf.windowsTests {
		ts.Run(Versioning_WORM_remove_delete_marker_under_bucket_default_retention)
	}
	ts.Run(Versioning_WORM_trailing_slash_counterpart)
	ts.Run(Versioning_WORM_null_version_locked_with_legal_hold)
	ts.Run(Versioning_WORM_PutObject_new_version_lock_settings)
	ts.Run(Versioning_WORM_DeleteObject_promoted_version_lock_settings)
	// Concurrent requests
	// Versioninig_concurrent_upload_object
	ts.Run(Versioning_AccessControl_GetObjectVersion)
	ts.Run(Versioning_AccessControl_HeadObjectVersion)
	ts.Run(Versioning_AccessControl_object_tagging_policy)
	if !ts.conf.windowsTests {
		ts.Run(Versioning_AccessControl_DeleteObject_policy)
	}
	ts.Run(Versioning_AccessControl_GetObjectAttributes_policy)
}

func TestVersioningDisabled(ts *TestState) {
	ts.Run(VersioningDisabled_GetBucketVersioning_not_configured)
	ts.Run(VersioningDisabled_GetBucketVersioning_no_such_bucket)
	ts.Run(VersioningDisabled_PutBucketVersioning_not_configured)
}

func TestRouter(ts *TestState) {
	ts.Run(RouterPutPartNumberWithoutUploadId)
	ts.Run(RouterPostRoot)
	ts.Run(RouterPostObjectWithoutQuery)
	ts.Run(RouterPUTObjectOnlyUploadId)
	ts.Run(RouterGetUploadsWithKey)
	ts.Run(RouterCopySourceNotAllowed)
	ts.Run(RouterListVersionsWithKey)
	ts.Run(RouterUploadsWithUploadId)
	ts.Run(RouterObjectAnnotationNotImplemented)
	ts.Run(RouterRenameObjectNotImplemented)
	ts.Run(RouterObjectTorrentMethodNotAllowed)
	ts.Run(RouterPartMethodNotAllowed)
	ts.Run(RouterInvalidURLEscape)
}

func TestPostObject(ts *TestState) {
	ts.Run(PostObject_invalid_content_type)
	ts.Run(PostObject_missing_boundary)
	ts.Run(PostObject_partial_auth_fields)
	ts.Run(PostObject_invalid_algorithm)
	ts.Run(PostObject_invalid_date)
	ts.Run(PostObject_invalid_credential_format)
	ts.Run(PostObject_incorrect_region)
	ts.Run(PostObject_non_existing_access_key)
	ts.Run(PostObject_signature_mismatch)
	ts.Run(PostObject_expired_due_to_date)
	ts.Run(PostObject_access_denied)
	ts.Run(PostObject_bucket_policy_object_resource)
	ts.Run(PostObject_bucket_policy_explicit_deny)
	ts.Run(PostObject_tagging_requires_put_object_tagging)
	ts.Run(PostObject_tagging_bucket_policy_explicit_deny)
	ts.Run(PostObject_empty_tag_set_requires_only_put_object)
	ts.Run(PostObject_invalid_object_names)
	ts.Run(PostObject_policy_access_control)
	ts.Run(PostObject_policy_expired)
	ts.Run(PostObject_invalid_policy_document)
	ts.Run(PostObject_policy_condition_key_mismatch)
	ts.Run(PostObject_policy_extra_field)
	ts.Run(PostObject_policy_missing_bucket_condition)
	ts.Run(PostObject_policy_content_length_too_large)
	ts.Run(PostObject_policy_content_length_too_small)
	ts.Run(PostObject_success)
	ts.Run(PostObject_success_status_200)
	ts.Run(PostObject_success_status_201)
	ts.Run(PostObject_should_ignore_anything_after_file)
	ts.Run(PostObject_success_with_meta_properties)
	ts.Run(PostObject_default_content_type)
	ts.Run(PostObject_invalid_website_redirect_location)
	ts.Run(PostObject_invalid_tagging)
	ts.Run(PostObject_success_with_tagging)
	ts.Run(PostObject_success_double_dash_boundary)
	ts.Run(PostObject_file_without_filename)
	ts.Run(PostObject_file_before_key)
	ts.Run(PostObject_ignores_fields_after_file)
	ts.Run(PostObject_content_length_range_fields_after_file)
	ts.Run(PostObject_content_length_range_large_file)
	ts.Run(PostObject_content_length_range_under_min_keeps_object)
	ts.Run(PostObject_content_length_range_body_without_final_crlf)
	ts.Run(PostObject_short_closing_boundary_keeps_object)
	ts.Run(PostObject_small_file_with_short_closing_boundary)
	ts.Run(PostObject_small_file_with_field_after_file)
	ts.Run(PostObject_empty_file_with_field_after_file)
	ts.Run(PostObject_preamble_and_folded_header)
	ts.Run(PostObject_data_before_file_limit)
	ts.Run(PostObject_object_lock_success)
	ts.Run(PostObject_object_lock_invalid_fields)
	ts.Run(PostObject_object_lock_missing_bucket_config)
	ts.Run(PostObject_object_lock_default_retention)
	if !ts.conf.azureTests {
		ts.Run(PostObject_invalid_checksum_value)
		ts.Run(PostObject_invalid_checksum_algorithm)
		ts.Run(PostObject_multiple_checksum_headers)
		ts.Run(PostObject_checksums_success)
	}
	ts.Run(PostObject_sse_invalid_fields)
	if ts.conf.sseEnabled {
		ts.Run(PostObject_sse)
		ts.Run(PostObject_sse_kms_context)
		ts.Run(PostObject_sse_policy_conditions)
	} else {
		ts.Run(PostObject_unsupported_sse_not_implemented)
	}
	if ts.conf.sseKMSEnabled() {
		ts.Run(PostObject_sse_kms_bucket_default)
	}
	if ts.conf.sseCEnabled() {
		ts.Run(PostObject_sse_c_blocked)
	}
}

func TestServer(ts *TestState) {
	// TestServer tests s3 api server specific behaviors
	ts.Run(Server_large_http_header)
}

func TestUnsignedStreaminPayloadTrailer(ts *TestState) {
	// azure doesn't support checksums
	if !ts.conf.azureTests {
		ts.Run(UnsignedStreaminPayloadTrailer_malformed_trailer)
		ts.Run(UnsignedStreamingPayloadTrailer_missing_invalid_dec_content_length)
		ts.Run(UnsignedStreamingPayloadTrailer_invalid_trailing_checksum)
		ts.Run(UnsignedStreamingPayloadTrailer_incorrect_trailing_checksum)
		ts.Run(UnsignedStreamingPayloadTrailer_multiple_checksum_headers)
		ts.Run(UnsignedStreamingPayloadTrailer_sdk_algo_and_trailer_mismatch)
		ts.Run(UnsignedStreamingPayloadTrailer_incomplete_body)
		ts.Run(UnsignedStreamingPayloadTrailer_trailer_line_too_long)
		ts.Run(UnsignedStreamingPayloadTrailer_aborted_connection)
		ts.Run(UnsignedStreamingPayloadTrailer_invalid_chunk_size)
		ts.Run(UnsignedStreamingPayloadTrailer_content_length_payload_size_mismatch)
		ts.Run(UnsignedStreamingPayloadTrailer_no_trailer_should_calculate_crc64nvme)
		ts.Run(UnsignedStreamingPayloadTrailer_no_payload_trailer_only_headers)
		ts.Run(UnsignedStreamingPayloadTrailer_success_both_sdk_algo_and_trailer)
		ts.Run(UnsignedStreamingPayloadTrailer_strips_aws_chunked_content_encoding)
		ts.Run(UnsignedStreamingPayloadTrailer_UploadPart_no_trailer_composite_checksum)
		ts.Run(UnsignedStreamingPayloadTrailer_UploadPart_no_trailer_full_object)
		ts.Run(UnsignedStreamingPayloadTrailer_UploadPart_trailer_and_mp_algo_mismatch)
		ts.Run(UnsignedStreamingPayloadTrailer_UploadPart_success_with_trailer)
		ts.Run(UnsignedStreamingPayloadTrailer_content_md5_with_trailer)
		ts.Run(UnsignedStreamingPayloadTrailer_content_md5_and_trailer_bad_digest)
		ts.Run(UnsignedStreamingPayloadTrailer_UploadPart_content_md5_with_trailer)
		ts.Run(UnsignedStreamingPayloadTrailer_UploadPart_content_md5_mp_algo_mismatch)
		ts.Run(UnsignedStreamingPayloadTrailer_not_allowed)
	}
}

func TestSignedStreaminPayload(ts *TestState) {
	if !ts.conf.azureTests {
		ts.Run(SignedStreamingPayload_invalid_encoding)
		ts.Run(SignedStreamingPayload_invalid_chunk_size)
		ts.Run(SignedStreamingPayload_decoded_content_length_mismatch)
	}
}

func TestSignedStreaminPayloadTrailer(ts *TestState) {
	if !ts.conf.azureTests {
		ts.Run(SignedStreamingPayloadTrailer_malformed_trailer)
		ts.Run(SignedStreamingPayloadTrailer_incomplete_body)
		ts.Run(SignedStreamingPayloadTrailer_missing_x_amz_trailer_header)
		ts.Run(SignedStreamingPayloadTrailer_invalid_checksum)
		ts.Run(SignedStreamingPayloadTrailer_bad_digest)
		ts.Run(SignedStreamingPayloadTrailer_success)
	}
}

func TestNoAclMode(ts *TestState) {
	ts.Run(NoAclMode_CreateBucket_with_acl)
	ts.Run(NoAclMode_PutBucketAcl)
}

// TestListBucketsAccessible runs against a gateway started with
// --list-buckets-scope accessible.
func TestListBucketsAccessible(ts *TestState) {
	ts.Run(ListBucketsAccessible_policy_shared_bucket)
	ts.Run(ListBucketsAccessible_acl_shared_bucket)
	ts.Run(ListBucketsAccessible_public_bucket_hidden)
	ts.Run(ListBucketsAccessible_deny_hides_bucket)
	ts.Run(ListBucketsAccessible_prefix_scoped_grant)
	ts.Run(ListBucketsAccessible_signature_scoped_grant)
	ts.Run(ListBucketsAccessible_pagination)
	ts.Run(ListBucketsAccessible_root_and_admin_unchanged)
}

// TestListBucketsAll runs against a gateway started with
// --list-buckets-scope all.
func TestListBucketsAll(ts *TestState) {
	ts.Run(ListBucketsAll_user_lists_every_bucket)
	ts.Run(ListBucketsAll_pagination)
	ts.Run(ListBucketsAll_root_and_admin_unchanged)
}

func TestDataIntegrityETag(ts *TestState) {
	ts.Run(PutObject_data_integrity_etag)
	ts.Run(PutObject_dir_object_data_integrity_etag)
	ts.Run(UploadPart_data_integrity_etag)
	ts.Run(UploadPartCopy_data_integrity_etag)
	ts.Run(CompleteMultipartUpload_data_integrity_etag)
	ts.Run(GetPart_data_integrity_etag)
}

func TestPutBucketEncryption(ts *TestState) {
	ts.Run(PutBucketEncryption_non_existing_bucket)
	ts.Run(PutBucketEncryption_empty_body)
	ts.Run(PutBucketEncryption_malformed_body)
	ts.Run(PutBucketEncryption_invalid_algorithm)
	ts.Run(PutBucketEncryption_invalid_kms_key_id)
	ts.Run(PutBucketEncryption_invalid_blocked_encryption_types)
	ts.Run(PutBucketEncryption_fills_in_defaults)
	ts.Run(PutBucketEncryption_success)
	ts.Run(PutBucketEncryption_access_control)
	ts.Run(PutBucketEncryption_anonymous)
	ts.Run(PutBucketEncryption_body_size_limit)
}

func TestGetBucketEncryption(ts *TestState) {
	ts.Run(GetBucketEncryption_non_existing_bucket)
	ts.Run(GetBucketEncryption_default_configuration)
	ts.Run(GetBucketEncryption_access_control)
}

func TestDeleteBucketEncryption(ts *TestState) {
	ts.Run(DeleteBucketEncryption_non_existing_bucket)
	ts.Run(DeleteBucketEncryption_unset_configuration)
	ts.Run(DeleteBucketEncryption_resets_to_default)
	ts.Run(DeleteBucketEncryption_access_control)
}

type IntTest func(s3 *S3Conf) error

type IntTests map[string]IntTest

func GetIntTests() IntTests {
	return IntTests{
		"S3IAMAccessControl_retention_shortening_needs_bypass":                             S3IAMAccessControl_retention_shortening_needs_bypass,
		"S3IAMSession_get_caller_identity_matches_s3_principal":                            S3IAMSession_get_caller_identity_matches_s3_principal,
		"S3IAMSession_condition_identity_keys":                                             S3IAMSession_condition_identity_keys,
		"S3IAMSession_delete_objects_authorizes_each_key":                                  S3IAMSession_delete_objects_authorizes_each_key,
		"S3IAMSession_governance_bypass_via_role_policy":                                   S3IAMSession_governance_bypass_via_role_policy,
		"S3IAMSession_create_bucket_via_role_policy":                                       S3IAMSession_create_bucket_via_role_policy,
		"S3IAMSession_deleted_role_invalidates_session":                                    S3IAMSession_deleted_role_invalidates_session,
		"S3IAMSession_chained_session_outlives_source_role":                                S3IAMSession_chained_session_outlives_source_role,
		"S3IAMSession_revoke_older_sessions_role_policy":                                   S3IAMSession_revoke_older_sessions_role_policy,
		"S3IAMSession_revoke_older_sessions_long_term_user_unaffected":                     S3IAMSession_revoke_older_sessions_long_term_user_unaffected,
		"S3IAMSession_revoke_older_sessions_bucket_policy":                                 S3IAMSession_revoke_older_sessions_bucket_policy,
		"S3IAMSession_presigned_url_with_session_credentials":                              S3IAMSession_presigned_url_with_session_credentials,
		"S3IAMSession_padded_session_token":                                                S3IAMSession_padded_session_token,
		"S3IAMSession_missing_and_wrong_security_token":                                    S3IAMSession_missing_and_wrong_security_token,
		"S3IAMSession_bucket_policy_deny_overrides_role_allow":                             S3IAMSession_bucket_policy_deny_overrides_role_allow,
		"S3IAMSession_session_policy_filters_bucket_policy_grant":                          S3IAMSession_session_policy_filters_bucket_policy_grant,
		"S3IAMSession_bucket_policy_allows_without_role_policy":                            S3IAMSession_bucket_policy_allows_without_role_policy,
		"S3IAMSession_session_policy_without_role_policy_denied":                           S3IAMSession_session_policy_without_role_policy_denied,
		"S3IAMSession_session_policy_scopes_to_prefix":                                     S3IAMSession_session_policy_scopes_to_prefix,
		"S3IAMSession_role_policy_deny_overrides_session_allow":                            S3IAMSession_role_policy_deny_overrides_session_allow,
		"S3IAMSession_session_policy_explicit_deny_overrides_role":                         S3IAMSession_session_policy_explicit_deny_overrides_role,
		"S3IAMSession_session_policy_cannot_widen_role":                                    S3IAMSession_session_policy_cannot_widen_role,
		"S3IAMSession_session_policy_narrows_role":                                         S3IAMSession_session_policy_narrows_role,
		"S3IAMSession_role_policy_resource_scoped":                                         S3IAMSession_role_policy_resource_scoped,
		"S3IAMSession_role_policy_explicit_deny_wins":                                      S3IAMSession_role_policy_explicit_deny_wins,
		"S3IAMSession_role_without_policy_denied":                                          S3IAMSession_role_without_policy_denied,
		"S3IAMSession_role_policy_allows":                                                  S3IAMSession_role_policy_allows,
		"S3IAMSession_AssumeRoleWithWebIdentity_github_oidc_live":                          S3IAMSession_AssumeRoleWithWebIdentity_github_oidc_live,
		"S3IAMSession_web_identity_session_on_s3":                                          S3IAMSession_web_identity_session_on_s3,
		"S3IAMSession_GetRole_role_last_used_recorded":                                     S3IAMSession_GetRole_role_last_used_recorded,
		"S3IAMSession_role_last_used_records_s3":                                           S3IAMSession_role_last_used_records_s3,
		"S3IAMStatelessSession_header_presigned_and_post":                                  S3IAMStatelessSession_header_presigned_and_post,
		"S3IAMStatelessSession_expired_token":                                              S3IAMStatelessSession_expired_token,
		"S3IAMStatelessSession_token_must_be_sealed_by_the_service":                        S3IAMStatelessSession_token_must_be_sealed_by_the_service,
		"S3IAMAccessControl_retention_extension_needs_no_bypass":                           S3IAMAccessControl_retention_extension_needs_no_bypass,
		"S3IAMAccessControl_delete_objects_authorizes_each_key":                            S3IAMAccessControl_delete_objects_authorizes_each_key,
		"S3IAMAccessControl_delete_objects_version_needs_separate_permission":              S3IAMAccessControl_delete_objects_version_needs_separate_permission,
		"S3IAMAccessControl_delete_objects_bucket_policy_deny_per_key":                     S3IAMAccessControl_delete_objects_bucket_policy_deny_per_key,
		"S3IAMAccessControl_delete_objects_deny_across_versioned_split":                    S3IAMAccessControl_delete_objects_deny_across_versioned_split,
		"S3IAMAccessControl_no_policy_denies":                                              S3IAMAccessControl_no_policy_denies,
		"S3IAMAccessControl_root_bypasses_policies":                                        S3IAMAccessControl_root_bypasses_policies,
		"S3IAMAccessControl_identity_policy_allows_without_bucket_policy":                  S3IAMAccessControl_identity_policy_allows_without_bucket_policy,
		"S3IAMAccessControl_identity_policy_action_wildcards":                              S3IAMAccessControl_identity_policy_action_wildcards,
		"S3IAMAccessControl_identity_policy_resource_scoping":                              S3IAMAccessControl_identity_policy_resource_scoping,
		"S3IAMAccessControl_identity_policy_bucket_vs_object_arn":                          S3IAMAccessControl_identity_policy_bucket_vs_object_arn,
		"S3IAMAccessControl_post_object_identity_policy_resource_scoping":                  S3IAMAccessControl_post_object_identity_policy_resource_scoping,
		"S3IAMAccessControl_post_object_tagging_identity_policy":                           S3IAMAccessControl_post_object_tagging_identity_policy,
		"S3IAMAccessControl_post_object_lock_identity_policy":                              S3IAMAccessControl_post_object_lock_identity_policy,
		"S3IAMAccessControl_identity_policy_not_action_and_not_resource":                   S3IAMAccessControl_identity_policy_not_action_and_not_resource,
		"S3IAMAccessControl_identity_policy_explicit_deny_wins":                            S3IAMAccessControl_identity_policy_explicit_deny_wins,
		"S3IAMAccessControl_multiple_inline_policies_combine":                              S3IAMAccessControl_multiple_inline_policies_combine,
		"S3IAMAccessControl_bucket_policy_allows_without_identity_policy":                  S3IAMAccessControl_bucket_policy_allows_without_identity_policy,
		"S3IAMAccessControl_bucket_policy_explicit_deny":                                   S3IAMAccessControl_bucket_policy_explicit_deny,
		"S3IAMAccessControl_policy_combinations":                                           S3IAMAccessControl_policy_combinations,
		"S3IAMAccessControl_copy_object_requires_both_sides":                               S3IAMAccessControl_copy_object_requires_both_sides,
		"S3IAMAccessControl_put_object_tagging_split_sources":                              S3IAMAccessControl_put_object_tagging_split_sources,
		"S3IAMAccessControl_copy_object_tagging_split_sources":                             S3IAMAccessControl_copy_object_tagging_split_sources,
		"S3IAMAccessControl_create_multipart_upload_tagging_split_sources":                 S3IAMAccessControl_create_multipart_upload_tagging_split_sources,
		"S3IAMAccessControl_post_object_tagging_split_sources":                             S3IAMAccessControl_post_object_tagging_split_sources,
		"S3IAMAccessControl_put_object_lock_split_sources":                                 S3IAMAccessControl_put_object_lock_split_sources,
		"S3IAMAccessControl_get_object_attributes_split_sources":                           S3IAMAccessControl_get_object_attributes_split_sources,
		"S3IAMAccessControl_get_object_attributes_missing_object":                          S3IAMAccessControl_get_object_attributes_missing_object,
		"S3IAMAccessControl_create_bucket":                                                 S3IAMAccessControl_create_bucket,
		"S3IAMAccessControl_list_buckets":                                                  S3IAMAccessControl_list_buckets,
		"S3IAMAccessControl_governance_bypass_sources":                                     S3IAMAccessControl_governance_bypass_sources,
		"S3IAMAccessControl_governance_without_bypass_header":                              S3IAMAccessControl_governance_without_bypass_header,
		"S3IAMAccessControl_compliance_mode_not_bypassable":                                S3IAMAccessControl_compliance_mode_not_bypassable,
		"S3IAMAccessControl_governance_bypass_delete_objects":                              S3IAMAccessControl_governance_bypass_delete_objects,
		"S3IAMAccessControl_governance_bypass_put_object_retention":                        S3IAMAccessControl_governance_bypass_put_object_retention,
		"S3IAMAccessControl_condition_source_ip":                                           S3IAMAccessControl_condition_source_ip,
		"S3IAMAccessControl_condition_negated_operator_needs_context":                      S3IAMAccessControl_condition_negated_operator_needs_context,
		"S3IAMAccessControl_condition_request_keys":                                        S3IAMAccessControl_condition_request_keys,
		"S3IAMAccessControl_condition_identity_keys":                                       S3IAMAccessControl_condition_identity_keys,
		"S3IAMAccessControl_condition_principal_tag":                                       S3IAMAccessControl_condition_principal_tag,
		"S3IAMAccessControl_condition_on_deny_statement":                                   S3IAMAccessControl_condition_on_deny_statement,
		"S3IAMAccessControl_condition_multiple_keys_anded":                                 S3IAMAccessControl_condition_multiple_keys_anded,
		"S3IAMAccessControl_condition_if_none_match_required":                              S3IAMAccessControl_condition_if_none_match_required,
		"S3IAMAccessControl_condition_conditional_write_values":                            S3IAMAccessControl_condition_conditional_write_values,
		"S3IAMAccessControl_condition_if_match_delete_object":                              S3IAMAccessControl_condition_if_match_delete_object,
		"S3IAMAccessControl_condition_if_match_versioned_delete":                           S3IAMAccessControl_condition_if_match_versioned_delete,
		"S3IAMAccessControl_condition_conditional_write_keys_ignore_reads":                 S3IAMAccessControl_condition_conditional_write_keys_ignore_reads,
		"S3IAMAccessControl_condition_conditional_write_keys_cover_copies":                 S3IAMAccessControl_condition_conditional_write_keys_cover_copies,
		"S3IAMAccessControl_condition_if_match_bucket_level_write":                         S3IAMAccessControl_condition_if_match_bucket_level_write,
		"S3IAMAccessControl_condition_if_match_ignores_delete_objects":                     S3IAMAccessControl_condition_if_match_ignores_delete_objects,
		"S3IAMAccessControl_condition_signature_keys":                                      S3IAMAccessControl_condition_signature_keys,
		"S3IAMAccessControl_condition_encryption_keys":                                     S3IAMAccessControl_condition_encryption_keys,
		"S3IAMAccessControl_inactive_and_deleted_credentials":                              S3IAMAccessControl_inactive_and_deleted_credentials,
		"S3IAMSession_bucket_policy_role_arn_covers_every_session":                         S3IAMSession_bucket_policy_role_arn_covers_every_session,
		"S3IAMSession_bucket_policy_names_one_session":                                     S3IAMSession_bucket_policy_names_one_session,
		"S3IAMSession_bucket_policy_account_delegates":                                     S3IAMSession_bucket_policy_account_delegates,
		"S3IAMSession_bucket_policy_session_principal_forms":                               S3IAMSession_bucket_policy_session_principal_forms,
		"S3IAMPrincipal_accepted_forms":                                                    S3IAMPrincipal_accepted_forms,
		"S3IAMPrincipal_rejected_forms":                                                    S3IAMPrincipal_rejected_forms,
		"S3IAMPrincipal_empty_forms":                                                       S3IAMPrincipal_empty_forms,
		"S3IAMPrincipal_user_arn_names_only_that_user":                                     S3IAMPrincipal_user_arn_names_only_that_user,
		"S3IAMPrincipal_pathed_user_arn":                                                   S3IAMPrincipal_pathed_user_arn,
		"S3IAMPrincipal_account_delegates_but_does_not_grant":                              S3IAMPrincipal_account_delegates_but_does_not_grant,
		"S3IAMPrincipal_role_arn_does_not_match_a_user":                                    S3IAMPrincipal_role_arn_does_not_match_a_user,
		"S3IAMPrincipal_deleted_user_arn_rejected":                                         S3IAMPrincipal_deleted_user_arn_rejected,
		"S3IAMPrincipal_wildcard_grants_everyone":                                          S3IAMPrincipal_wildcard_grants_everyone,
		"S3IAMAccessControl_access_key_last_used_records_s3":                               S3IAMAccessControl_access_key_last_used_records_s3,
		"Authentication_invalid_auth_header":                                               Authentication_invalid_auth_header,
		"Authentication_unsupported_signature_version":                                     Authentication_unsupported_signature_version,
		"Authentication_missing_components":                                                Authentication_missing_components,
		"Authentication_malformed_component":                                               Authentication_malformed_component,
		"Authentication_missing_credentials":                                               Authentication_missing_credentials,
		"Authentication_missing_signedheaders":                                             Authentication_missing_signedheaders,
		"Authentication_missing_signature":                                                 Authentication_missing_signature,
		"Authentication_malformed_credential":                                              Authentication_malformed_credential,
		"Authentication_credentials_invalid_terminal":                                      Authentication_credentials_invalid_terminal,
		"Authentication_credentials_incorrect_service":                                     Authentication_credentials_incorrect_service,
		"Authentication_credentials_incorrect_region":                                      Authentication_credentials_incorrect_region,
		"Authentication_credentials_incorrect_region_head":                                 Authentication_credentials_incorrect_region_head,
		"Authentication_credentials_invalid_date":                                          Authentication_credentials_invalid_date,
		"Authentication_credentials_future_date":                                           Authentication_credentials_future_date,
		"Authentication_credentials_past_date":                                             Authentication_credentials_past_date,
		"Authentication_credentials_non_existing_access_key":                               Authentication_credentials_non_existing_access_key,
		"Authentication_missing_date_header":                                               Authentication_missing_date_header,
		"Authentication_invalid_date_header":                                               Authentication_invalid_date_header,
		"Authentication_date_mismatch":                                                     Authentication_date_mismatch,
		"Authentication_incorrect_payload_hash":                                            Authentication_incorrect_payload_hash,
		"Authentication_invalid_sha256_payload_hash":                                       Authentication_invalid_sha256_payload_hash,
		"Authentication_unsigned_required_header":                                          Authentication_unsigned_required_header,
		"Authentication_unsigned_non_required_header":                                      Authentication_unsigned_non_required_header,
		"Authentication_signature_error_incorrect_secret_key":                              Authentication_signature_error_incorrect_secret_key,
		"Authentication_sigv2_not_supported":                                               Authentication_sigv2_not_supported,
		"Authentication_with_expect_header":                                                Authentication_with_expect_header,
		"Authentication_absolute_form_request_target":                                      Authentication_absolute_form_request_target,
		"Authentication_absolute_form_another_bucket_host":                                 Authentication_absolute_form_another_bucket_host,
		"Authentication_origin_form_another_bucket_host":                                   Authentication_origin_form_another_bucket_host,
		"Authentication_path_style_extra_leading_slash":                                    Authentication_path_style_extra_leading_slash,
		"IAMAuth_invalid_auth_header":                                                      IAMAuth_invalid_auth_header,
		"IAMAuth_unsupported_signature_version":                                            IAMAuth_unsupported_signature_version,
		"IAMAuth_malformed_component":                                                      IAMAuth_malformed_component,
		"IAMAuth_missing_authorization_component":                                          IAMAuth_missing_authorization_component,
		"IAMAuth_malformed_credential":                                                     IAMAuth_malformed_credential,
		"IAMAuth_credentials_invalid_terminal":                                             IAMAuth_credentials_invalid_terminal,
		"IAMAuth_credentials_incorrect_service":                                            IAMAuth_credentials_incorrect_service,
		"IAMAuth_credentials_incorrect_region":                                             IAMAuth_credentials_incorrect_region,
		"IAMAuth_credentials_invalid_date":                                                 IAMAuth_credentials_invalid_date,
		"IAMAuth_credentials_future_date":                                                  IAMAuth_credentials_future_date,
		"IAMAuth_credentials_past_date":                                                    IAMAuth_credentials_past_date,
		"IAMAuth_credentials_non_existing_access_key":                                      IAMAuth_credentials_non_existing_access_key,
		"IAMAuth_missing_date_header":                                                      IAMAuth_missing_date_header,
		"IAMAuth_invalid_date_header":                                                      IAMAuth_invalid_date_header,
		"IAMAuth_date_mismatch":                                                            IAMAuth_date_mismatch,
		"IAMAuth_invalid_sha256_payload_hash_ignored":                                      IAMAuth_invalid_sha256_payload_hash_ignored,
		"IAMAuth_unsigned_required_header":                                                 IAMAuth_unsigned_required_header,
		"IAMAuth_unsigned_non_required_header":                                             IAMAuth_unsigned_non_required_header,
		"IAMAuth_signature_error_incorrect_secret_key":                                     IAMAuth_signature_error_incorrect_secret_key,
		"IAMAuth_sigv2_not_supported":                                                      IAMAuth_sigv2_not_supported,
		"IAMAuth_with_expect_header":                                                       IAMAuth_with_expect_header,
		"IAMQueryAuth_success":                                                             IAMQueryAuth_success,
		"IAMQueryAuth_security_token_not_supported":                                        IAMQueryAuth_security_token_not_supported,
		"IAMQueryAuth_unsupported_algorithm":                                               IAMQueryAuth_unsupported_algorithm,
		"IAMQueryAuth_ECDSA_not_supported":                                                 IAMQueryAuth_ECDSA_not_supported,
		"IAMQueryAuth_missing_query_parameters":                                            IAMQueryAuth_missing_query_parameters,
		"IAMQueryAuth_malformed_credential":                                                IAMQueryAuth_malformed_credential,
		"IAMQueryAuth_credentials_invalid_terminal":                                        IAMQueryAuth_credentials_invalid_terminal,
		"IAMQueryAuth_credentials_incorrect_service":                                       IAMQueryAuth_credentials_incorrect_service,
		"IAMQueryAuth_credentials_incorrect_region":                                        IAMQueryAuth_credentials_incorrect_region,
		"IAMQueryAuth_credentials_invalid_date":                                            IAMQueryAuth_credentials_invalid_date,
		"IAMQueryAuth_non_existing_access_key":                                             IAMQueryAuth_non_existing_access_key,
		"IAMQueryAuth_invalid_date":                                                        IAMQueryAuth_invalid_date,
		"IAMQueryAuth_date_mismatch":                                                       IAMQueryAuth_date_mismatch,
		"IAMQueryAuth_unsigned_query_parameter":                                            IAMQueryAuth_unsigned_query_parameter,
		"IAMQueryAuth_incorrect_secret_key":                                                IAMQueryAuth_incorrect_secret_key,
		"IAMQueryAuth_invalid_sha256_payload_hash_ignored":                                 IAMQueryAuth_invalid_sha256_payload_hash_ignored,
		"IAMQueryAuth_with_expect_header":                                                  IAMQueryAuth_with_expect_header,
		"IAMCreateUser_user_already_exists":                                                IAMCreateUser_user_already_exists,
		"IAMCreateUser_already_exists_case_insensitive":                                    IAMCreateUser_already_exists_case_insensitive,
		"IAMCreateUser_invalid_user_name":                                                  IAMCreateUser_invalid_user_name,
		"IAMCreateUser_long_user_name":                                                     IAMCreateUser_long_user_name,
		"IAMCreateUser_missing_user_name":                                                  IAMCreateUser_missing_user_name,
		"IAMCreateUser_invalid_tag_key":                                                    IAMCreateUser_invalid_tag_key,
		"IAMCreateUser_invalid_tag_value":                                                  IAMCreateUser_invalid_tag_value,
		"IAMCreateUser_long_tag_key":                                                       IAMCreateUser_long_tag_key,
		"IAMCreateUser_long_tag_value":                                                     IAMCreateUser_long_tag_value,
		"IAMCreateUser_duplicate_tag_keys":                                                 IAMCreateUser_duplicate_tag_keys,
		"IAMCreateUser_success":                                                            IAMCreateUser_success,
		"IAMCreateUser_default_path":                                                       IAMCreateUser_default_path,
		"IAMCreateUser_invalid_path":                                                       IAMCreateUser_invalid_path,
		"IAMCreateUser_long_path":                                                          IAMCreateUser_long_path,
		"IAMGetUser_long_user_name":                                                        IAMGetUser_long_user_name,
		"IAMGetUser_invalid_user_name":                                                     IAMGetUser_invalid_user_name,
		"IAMGetUser_non_existing_user":                                                     IAMGetUser_non_existing_user,
		"IAMGetUser_success":                                                               IAMGetUser_success,
		"IAMGetUser_root_user":                                                             IAMGetUser_root_user,
		"IAMListUsers_invalid_path_prefix":                                                 IAMListUsers_invalid_path_prefix,
		"IAMListUsers_long_path_prefix":                                                    IAMListUsers_long_path_prefix,
		"IAMListUsers_invalid_max_items":                                                   IAMListUsers_invalid_max_items,
		"IAMListUsers_invalid_max_items_format":                                            IAMListUsers_invalid_max_items_format,
		"IAMListUsers_empty_result":                                                        IAMListUsers_empty_result,
		"IAMListUsers_success":                                                             IAMListUsers_success,
		"IAMListUsers_path_prefix":                                                         IAMListUsers_path_prefix,
		"IAMListUsers_pagination":                                                          IAMListUsers_pagination,
		"IAMListUsers_path_prefix_pagination":                                              IAMListUsers_path_prefix_pagination,
		"IAMDeleteUser_invalid_user_name":                                                  IAMDeleteUser_invalid_user_name,
		"IAMDeleteUser_long_user_name":                                                     IAMDeleteUser_long_user_name,
		"IAMDeleteUser_non_existing_user":                                                  IAMDeleteUser_non_existing_user,
		"IAMDeleteUser_has_access_keys":                                                    IAMDeleteUser_has_access_keys,
		"IAMDeleteUser_success":                                                            IAMDeleteUser_success,
		"IAMUpdateUser_invalid_user_name":                                                  IAMUpdateUser_invalid_user_name,
		"IAMUpdateUser_long_user_name":                                                     IAMUpdateUser_long_user_name,
		"IAMUpdateUser_invalid_new_user_name":                                              IAMUpdateUser_invalid_new_user_name,
		"IAMUpdateUser_long_new_user_name":                                                 IAMUpdateUser_long_new_user_name,
		"IAMUpdateUser_non_existing_user":                                                  IAMUpdateUser_non_existing_user,
		"IAMUpdateUser_invalid_new_path":                                                   IAMUpdateUser_invalid_new_path,
		"IAMUpdateUser_long_new_path":                                                      IAMUpdateUser_long_new_path,
		"IAMUpdateUser_new_user_name_already_exists":                                       IAMUpdateUser_new_user_name_already_exists,
		"IAMUpdateUser_success":                                                            IAMUpdateUser_success,
		"IAMTagUser_missing_user_name":                                                     IAMTagUser_missing_user_name,
		"IAMTagUser_invalid_user_name":                                                     IAMTagUser_invalid_user_name,
		"IAMTagUser_user_name_too_long":                                                    IAMTagUser_user_name_too_long,
		"IAMTagUser_missing_tags":                                                          IAMTagUser_missing_tags,
		"IAMTagUser_missing_tag_key":                                                       IAMTagUser_missing_tag_key,
		"IAMTagUser_missing_tag_value":                                                     IAMTagUser_missing_tag_value,
		"IAMTagUser_empty_tag_key":                                                         IAMTagUser_empty_tag_key,
		"IAMTagUser_tag_key_too_long":                                                      IAMTagUser_tag_key_too_long,
		"IAMTagUser_invalid_tag_key":                                                       IAMTagUser_invalid_tag_key,
		"IAMTagUser_tag_value_too_long":                                                    IAMTagUser_tag_value_too_long,
		"IAMTagUser_invalid_tag_value":                                                     IAMTagUser_invalid_tag_value,
		"IAMTagUser_duplicate_tag_keys":                                                    IAMTagUser_duplicate_tag_keys,
		"IAMTagUser_too_many_tags":                                                         IAMTagUser_too_many_tags,
		"IAMTagUser_non_existing_user":                                                     IAMTagUser_non_existing_user,
		"IAMTagUser_tag_limit_exceeded":                                                    IAMTagUser_tag_limit_exceeded,
		"IAMTagUser_success":                                                               IAMTagUser_success,
		"IAMTagUser_overwrites_existing_tag":                                               IAMTagUser_overwrites_existing_tag,
		"IAMUntagUser_missing_user_name":                                                   IAMUntagUser_missing_user_name,
		"IAMUntagUser_invalid_user_name":                                                   IAMUntagUser_invalid_user_name,
		"IAMUntagUser_user_name_too_long":                                                  IAMUntagUser_user_name_too_long,
		"IAMUntagUser_missing_tag_keys":                                                    IAMUntagUser_missing_tag_keys,
		"IAMUntagUser_invalid_tag_key":                                                     IAMUntagUser_invalid_tag_key,
		"IAMUntagUser_too_many_tag_keys":                                                   IAMUntagUser_too_many_tag_keys,
		"IAMUntagUser_non_existing_user":                                                   IAMUntagUser_non_existing_user,
		"IAMUntagUser_success":                                                             IAMUntagUser_success,
		"IAMUntagUser_removal_is_idempotent":                                               IAMUntagUser_removal_is_idempotent,
		"IAMUntagUser_case_insensitive_key":                                                IAMUntagUser_case_insensitive_key,
		"IAMListUserTags_missing_user_name":                                                IAMListUserTags_missing_user_name,
		"IAMListUserTags_invalid_user_name":                                                IAMListUserTags_invalid_user_name,
		"IAMListUserTags_user_name_too_long":                                               IAMListUserTags_user_name_too_long,
		"IAMListUserTags_invalid_max_items":                                                IAMListUserTags_invalid_max_items,
		"IAMListUserTags_invalid_max_items_format":                                         IAMListUserTags_invalid_max_items_format,
		"IAMListUserTags_non_existing_user":                                                IAMListUserTags_non_existing_user,
		"IAMListUserTags_empty_result":                                                     IAMListUserTags_empty_result,
		"IAMListUserTags_success":                                                          IAMListUserTags_success,
		"IAMListUserTags_pagination":                                                       IAMListUserTags_pagination,
		"IAMCreateAccessKey_missing_user_name":                                             IAMCreateAccessKey_missing_user_name,
		"IAMCreateAccessKey_empty_user_name":                                               IAMCreateAccessKey_empty_user_name,
		"IAMCreateAccessKey_infers_caller_user_name":                                       IAMCreateAccessKey_infers_caller_user_name,
		"IAMCreateAccessKey_invalid_user_name":                                             IAMCreateAccessKey_invalid_user_name,
		"IAMCreateAccessKey_long_user_name":                                                IAMCreateAccessKey_long_user_name,
		"IAMCreateAccessKey_non_existing_user":                                             IAMCreateAccessKey_non_existing_user,
		"IAMCreateAccessKey_limit_exceeded":                                                IAMCreateAccessKey_limit_exceeded,
		"IAMCreateAccessKey_success":                                                       IAMCreateAccessKey_success,
		"IAMUpdateAccessKey_missing_user_name":                                             IAMUpdateAccessKey_missing_user_name,
		"IAMUpdateAccessKey_infers_caller_user_name":                                       IAMUpdateAccessKey_infers_caller_user_name,
		"IAMUpdateAccessKey_inferred_user_name_scoped_to_caller":                           IAMUpdateAccessKey_inferred_user_name_scoped_to_caller,
		"IAMUpdateAccessKey_invalid_user_name":                                             IAMUpdateAccessKey_invalid_user_name,
		"IAMUpdateAccessKey_long_user_name":                                                IAMUpdateAccessKey_long_user_name,
		"IAMUpdateAccessKey_missing_access_key_id":                                         IAMUpdateAccessKey_missing_access_key_id,
		"IAMUpdateAccessKey_access_key_id_too_short":                                       IAMUpdateAccessKey_access_key_id_too_short,
		"IAMUpdateAccessKey_access_key_id_too_long":                                        IAMUpdateAccessKey_access_key_id_too_long,
		"IAMUpdateAccessKey_invalid_access_key_id_chars":                                   IAMUpdateAccessKey_invalid_access_key_id_chars,
		"IAMUpdateAccessKey_missing_status":                                                IAMUpdateAccessKey_missing_status,
		"IAMUpdateAccessKey_invalid_status":                                                IAMUpdateAccessKey_invalid_status,
		"IAMUpdateAccessKey_non_existing_user":                                             IAMUpdateAccessKey_non_existing_user,
		"IAMUpdateAccessKey_non_existing_access_key":                                       IAMUpdateAccessKey_non_existing_access_key,
		"IAMUpdateAccessKey_success":                                                       IAMUpdateAccessKey_success,
		"IAMDeleteAccessKey_missing_user_name":                                             IAMDeleteAccessKey_missing_user_name,
		"IAMDeleteAccessKey_infers_caller_user_name":                                       IAMDeleteAccessKey_infers_caller_user_name,
		"IAMDeleteAccessKey_inferred_user_name_scoped_to_caller":                           IAMDeleteAccessKey_inferred_user_name_scoped_to_caller,
		"IAMDeleteAccessKey_invalid_user_name":                                             IAMDeleteAccessKey_invalid_user_name,
		"IAMDeleteAccessKey_long_user_name":                                                IAMDeleteAccessKey_long_user_name,
		"IAMDeleteAccessKey_missing_access_key_id":                                         IAMDeleteAccessKey_missing_access_key_id,
		"IAMDeleteAccessKey_access_key_id_too_short":                                       IAMDeleteAccessKey_access_key_id_too_short,
		"IAMDeleteAccessKey_access_key_id_too_long":                                        IAMDeleteAccessKey_access_key_id_too_long,
		"IAMDeleteAccessKey_invalid_access_key_id_chars":                                   IAMDeleteAccessKey_invalid_access_key_id_chars,
		"IAMDeleteAccessKey_non_existing_user":                                             IAMDeleteAccessKey_non_existing_user,
		"IAMDeleteAccessKey_non_existing_access_key":                                       IAMDeleteAccessKey_non_existing_access_key,
		"IAMDeleteAccessKey_success":                                                       IAMDeleteAccessKey_success,
		"IAMGetAccessKeyLastUsed_missing_access_key_id":                                    IAMGetAccessKeyLastUsed_missing_access_key_id,
		"IAMGetAccessKeyLastUsed_access_key_id_too_short":                                  IAMGetAccessKeyLastUsed_access_key_id_too_short,
		"IAMGetAccessKeyLastUsed_access_key_id_too_long":                                   IAMGetAccessKeyLastUsed_access_key_id_too_long,
		"IAMGetAccessKeyLastUsed_invalid_access_key_id_chars":                              IAMGetAccessKeyLastUsed_invalid_access_key_id_chars,
		"IAMGetAccessKeyLastUsed_non_existing_access_key":                                  IAMGetAccessKeyLastUsed_non_existing_access_key,
		"IAMGetAccessKeyLastUsed_success":                                                  IAMGetAccessKeyLastUsed_success,
		"IAMListAccessKeys_missing_user_name":                                              IAMListAccessKeys_missing_user_name,
		"IAMListAccessKeys_infers_caller_user_name":                                        IAMListAccessKeys_infers_caller_user_name,
		"IAMListAccessKeys_invalid_user_name":                                              IAMListAccessKeys_invalid_user_name,
		"IAMListAccessKeys_long_user_name":                                                 IAMListAccessKeys_long_user_name,
		"IAMListAccessKeys_invalid_max_items":                                              IAMListAccessKeys_invalid_max_items,
		"IAMListAccessKeys_invalid_max_items_format":                                       IAMListAccessKeys_invalid_max_items_format,
		"IAMListAccessKeys_non_existing_user":                                              IAMListAccessKeys_non_existing_user,
		"IAMListAccessKeys_empty_result":                                                   IAMListAccessKeys_empty_result,
		"IAMListAccessKeys_success":                                                        IAMListAccessKeys_success,
		"IAMListAccessKeys_pagination":                                                     IAMListAccessKeys_pagination,
		"IAMPutUserPolicy_missing_user_name":                                               IAMPutUserPolicy_missing_user_name,
		"IAMPutUserPolicy_missing_policy_name":                                             IAMPutUserPolicy_missing_policy_name,
		"IAMPutUserPolicy_missing_policy_document":                                         IAMPutUserPolicy_missing_policy_document,
		"IAMPutUserPolicy_invalid_policy_name":                                             IAMPutUserPolicy_invalid_policy_name,
		"IAMPutUserPolicy_long_policy_name":                                                IAMPutUserPolicy_long_policy_name,
		"IAMPutUserPolicy_non_ascii_policy_document":                                       IAMPutUserPolicy_non_ascii_policy_document,
		"IAMPutUserPolicy_non_existing_user":                                               IAMPutUserPolicy_non_existing_user,
		"IAMPutUserPolicy_malformed_policy_document":                                       IAMPutUserPolicy_malformed_policy_document,
		"IAMPutUserPolicy_principal_not_allowed":                                           IAMPutUserPolicy_principal_not_allowed,
		"IAMPutUserPolicy_limit_exceeded":                                                  IAMPutUserPolicy_limit_exceeded,
		"IAMPutUserPolicy_success":                                                         IAMPutUserPolicy_success,
		"IAMPutUserPolicy_overwrite_updates_existing":                                      IAMPutUserPolicy_overwrite_updates_existing,
		"IAMGetUserPolicy_missing_user_name":                                               IAMGetUserPolicy_missing_user_name,
		"IAMGetUserPolicy_missing_policy_name":                                             IAMGetUserPolicy_missing_policy_name,
		"IAMGetUserPolicy_non_existing_user":                                               IAMGetUserPolicy_non_existing_user,
		"IAMGetUserPolicy_non_existing_policy":                                             IAMGetUserPolicy_non_existing_policy,
		"IAMGetUserPolicy_success":                                                         IAMGetUserPolicy_success,
		"IAMDeleteUserPolicy_missing_user_name":                                            IAMDeleteUserPolicy_missing_user_name,
		"IAMDeleteUserPolicy_missing_policy_name":                                          IAMDeleteUserPolicy_missing_policy_name,
		"IAMDeleteUserPolicy_non_existing_user":                                            IAMDeleteUserPolicy_non_existing_user,
		"IAMDeleteUserPolicy_non_existing_policy":                                          IAMDeleteUserPolicy_non_existing_policy,
		"IAMDeleteUserPolicy_success":                                                      IAMDeleteUserPolicy_success,
		"IAMDeleteUserPolicy_blocks_user_deletion":                                         IAMDeleteUserPolicy_blocks_user_deletion,
		"IAMListUserPolicies_missing_user_name":                                            IAMListUserPolicies_missing_user_name,
		"IAMListUserPolicies_non_existing_user":                                            IAMListUserPolicies_non_existing_user,
		"IAMListUserPolicies_invalid_max_items":                                            IAMListUserPolicies_invalid_max_items,
		"IAMListUserPolicies_empty_result":                                                 IAMListUserPolicies_empty_result,
		"IAMListUserPolicies_success":                                                      IAMListUserPolicies_success,
		"IAMListUserPolicies_pagination":                                                   IAMListUserPolicies_pagination,
		"IAMCreateRole_missing_role_name":                                                  IAMCreateRole_missing_role_name,
		"IAMCreateRole_invalid_role_name":                                                  IAMCreateRole_invalid_role_name,
		"IAMCreateRole_long_role_name":                                                     IAMCreateRole_long_role_name,
		"IAMCreateRole_already_exists":                                                     IAMCreateRole_already_exists,
		"IAMCreateRole_already_exists_case_insensitive":                                    IAMCreateRole_already_exists_case_insensitive,
		"IAMCreateRole_invalid_path":                                                       IAMCreateRole_invalid_path,
		"IAMCreateRole_long_path":                                                          IAMCreateRole_long_path,
		"IAMCreateRole_missing_assume_role_policy_document":                                IAMCreateRole_missing_assume_role_policy_document,
		"IAMCreateRole_non_ascii_assume_role_policy_document":                              IAMCreateRole_non_ascii_assume_role_policy_document,
		"IAMCreateRole_trust_policy_size_limit_exceeded":                                   IAMCreateRole_trust_policy_size_limit_exceeded,
		"IAMCreateRole_description_invalid_charset":                                        IAMCreateRole_description_invalid_charset,
		"IAMCreateRole_description_too_long":                                               IAMCreateRole_description_too_long,
		"IAMCreateRole_max_session_duration_invalid_format":                                IAMCreateRole_max_session_duration_invalid_format,
		"IAMCreateRole_max_session_duration_too_low":                                       IAMCreateRole_max_session_duration_too_low,
		"IAMCreateRole_max_session_duration_too_high":                                      IAMCreateRole_max_session_duration_too_high,
		"IAMCreateRole_duplicate_tag_keys":                                                 IAMCreateRole_duplicate_tag_keys,
		"IAMCreateRole_success":                                                            IAMCreateRole_success,
		"IAMCreateRole_defaults":                                                           IAMCreateRole_defaults,
		"IAMCreateRole_trust_policy_document_grammar":                                      IAMCreateRole_trust_policy_document_grammar,
		"IAMCreateRole_trust_policy_aws_principals":                                        IAMCreateRole_trust_policy_aws_principals,
		"IAMGetRole_missing_role_name":                                                     IAMGetRole_missing_role_name,
		"IAMGetRole_invalid_role_name":                                                     IAMGetRole_invalid_role_name,
		"IAMGetRole_long_role_name":                                                        IAMGetRole_long_role_name,
		"IAMGetRole_non_existing_role":                                                     IAMGetRole_non_existing_role,
		"IAMGetRole_success":                                                               IAMGetRole_success,
		"IAMGetRole_role_last_used_never_used":                                             IAMGetRole_role_last_used_never_used,
		"IAMListRoles_invalid_path_prefix":                                                 IAMListRoles_invalid_path_prefix,
		"IAMListRoles_long_path_prefix":                                                    IAMListRoles_long_path_prefix,
		"IAMListRoles_invalid_max_items":                                                   IAMListRoles_invalid_max_items,
		"IAMListRoles_invalid_max_items_format":                                            IAMListRoles_invalid_max_items_format,
		"IAMListRoles_empty_result":                                                        IAMListRoles_empty_result,
		"IAMListRoles_success":                                                             IAMListRoles_success,
		"IAMListRoles_path_prefix":                                                         IAMListRoles_path_prefix,
		"IAMListRoles_pagination":                                                          IAMListRoles_pagination,
		"IAMListRoles_path_prefix_pagination":                                              IAMListRoles_path_prefix_pagination,
		"IAMDeleteRole_missing_role_name":                                                  IAMDeleteRole_missing_role_name,
		"IAMDeleteRole_invalid_role_name":                                                  IAMDeleteRole_invalid_role_name,
		"IAMDeleteRole_long_role_name":                                                     IAMDeleteRole_long_role_name,
		"IAMDeleteRole_non_existing_role":                                                  IAMDeleteRole_non_existing_role,
		"IAMDeleteRole_has_policies":                                                       IAMDeleteRole_has_policies,
		"IAMDeleteRole_success":                                                            IAMDeleteRole_success,
		"IAMUpdateAssumeRolePolicy_missing_role_name":                                      IAMUpdateAssumeRolePolicy_missing_role_name,
		"IAMUpdateAssumeRolePolicy_missing_policy_document":                                IAMUpdateAssumeRolePolicy_missing_policy_document,
		"IAMUpdateAssumeRolePolicy_invalid_role_name":                                      IAMUpdateAssumeRolePolicy_invalid_role_name,
		"IAMUpdateAssumeRolePolicy_long_role_name":                                         IAMUpdateAssumeRolePolicy_long_role_name,
		"IAMUpdateAssumeRolePolicy_non_existing_role":                                      IAMUpdateAssumeRolePolicy_non_existing_role,
		"IAMUpdateAssumeRolePolicy_non_ascii_policy_document":                              IAMUpdateAssumeRolePolicy_non_ascii_policy_document,
		"IAMUpdateAssumeRolePolicy_trust_policy_size_limit_exceeded":                       IAMUpdateAssumeRolePolicy_trust_policy_size_limit_exceeded,
		"IAMUpdateAssumeRolePolicy_success":                                                IAMUpdateAssumeRolePolicy_success,
		"IAMUpdateAssumeRolePolicy_trust_policy_document_grammar":                          IAMUpdateAssumeRolePolicy_trust_policy_document_grammar,
		"IAMUpdateAssumeRolePolicy_trust_policy_aws_principals":                            IAMUpdateAssumeRolePolicy_trust_policy_aws_principals,
		"IAMTagRole_missing_role_name":                                                     IAMTagRole_missing_role_name,
		"IAMTagRole_invalid_role_name":                                                     IAMTagRole_invalid_role_name,
		"IAMTagRole_role_name_too_long":                                                    IAMTagRole_role_name_too_long,
		"IAMTagRole_missing_tags":                                                          IAMTagRole_missing_tags,
		"IAMTagRole_missing_tag_key":                                                       IAMTagRole_missing_tag_key,
		"IAMTagRole_missing_tag_value":                                                     IAMTagRole_missing_tag_value,
		"IAMTagRole_empty_tag_key":                                                         IAMTagRole_empty_tag_key,
		"IAMTagRole_tag_key_too_long":                                                      IAMTagRole_tag_key_too_long,
		"IAMTagRole_invalid_tag_key":                                                       IAMTagRole_invalid_tag_key,
		"IAMTagRole_tag_value_too_long":                                                    IAMTagRole_tag_value_too_long,
		"IAMTagRole_invalid_tag_value":                                                     IAMTagRole_invalid_tag_value,
		"IAMTagRole_duplicate_tag_keys":                                                    IAMTagRole_duplicate_tag_keys,
		"IAMTagRole_too_many_tags":                                                         IAMTagRole_too_many_tags,
		"IAMTagRole_non_existing_role":                                                     IAMTagRole_non_existing_role,
		"IAMTagRole_tag_limit_exceeded":                                                    IAMTagRole_tag_limit_exceeded,
		"IAMTagRole_success":                                                               IAMTagRole_success,
		"IAMTagRole_overwrites_existing_tag":                                               IAMTagRole_overwrites_existing_tag,
		"IAMTagRole_isolated_from_same_named_user":                                         IAMTagRole_isolated_from_same_named_user,
		"IAMUntagRole_missing_role_name":                                                   IAMUntagRole_missing_role_name,
		"IAMUntagRole_invalid_role_name":                                                   IAMUntagRole_invalid_role_name,
		"IAMUntagRole_role_name_too_long":                                                  IAMUntagRole_role_name_too_long,
		"IAMUntagRole_missing_tag_keys":                                                    IAMUntagRole_missing_tag_keys,
		"IAMUntagRole_invalid_tag_key":                                                     IAMUntagRole_invalid_tag_key,
		"IAMUntagRole_too_many_tag_keys":                                                   IAMUntagRole_too_many_tag_keys,
		"IAMUntagRole_non_existing_role":                                                   IAMUntagRole_non_existing_role,
		"IAMUntagRole_success":                                                             IAMUntagRole_success,
		"IAMUntagRole_removal_is_idempotent":                                               IAMUntagRole_removal_is_idempotent,
		"IAMUntagRole_case_insensitive_key":                                                IAMUntagRole_case_insensitive_key,
		"IAMUntagRole_removes_only_named_keys":                                             IAMUntagRole_removes_only_named_keys,
		"IAMListRoleTags_missing_role_name":                                                IAMListRoleTags_missing_role_name,
		"IAMListRoleTags_invalid_role_name":                                                IAMListRoleTags_invalid_role_name,
		"IAMListRoleTags_role_name_too_long":                                               IAMListRoleTags_role_name_too_long,
		"IAMListRoleTags_invalid_max_items":                                                IAMListRoleTags_invalid_max_items,
		"IAMListRoleTags_invalid_max_items_format":                                         IAMListRoleTags_invalid_max_items_format,
		"IAMListRoleTags_non_existing_role":                                                IAMListRoleTags_non_existing_role,
		"IAMListRoleTags_empty_result":                                                     IAMListRoleTags_empty_result,
		"IAMListRoleTags_success":                                                          IAMListRoleTags_success,
		"IAMListRoleTags_pagination":                                                       IAMListRoleTags_pagination,
		"IAMPutRolePolicy_missing_role_name":                                               IAMPutRolePolicy_missing_role_name,
		"IAMPutRolePolicy_missing_policy_name":                                             IAMPutRolePolicy_missing_policy_name,
		"IAMPutRolePolicy_missing_policy_document":                                         IAMPutRolePolicy_missing_policy_document,
		"IAMPutRolePolicy_invalid_policy_name":                                             IAMPutRolePolicy_invalid_policy_name,
		"IAMPutRolePolicy_long_policy_name":                                                IAMPutRolePolicy_long_policy_name,
		"IAMPutRolePolicy_non_ascii_policy_document":                                       IAMPutRolePolicy_non_ascii_policy_document,
		"IAMPutRolePolicy_non_existing_role":                                               IAMPutRolePolicy_non_existing_role,
		"IAMPutRolePolicy_malformed_policy_document":                                       IAMPutRolePolicy_malformed_policy_document,
		"IAMPutRolePolicy_principal_not_allowed":                                           IAMPutRolePolicy_principal_not_allowed,
		"IAMPutRolePolicy_limit_exceeded":                                                  IAMPutRolePolicy_limit_exceeded,
		"IAMPutRolePolicy_success":                                                         IAMPutRolePolicy_success,
		"IAMPutRolePolicy_overwrite_updates_existing":                                      IAMPutRolePolicy_overwrite_updates_existing,
		"IAMGetRolePolicy_missing_role_name":                                               IAMGetRolePolicy_missing_role_name,
		"IAMGetRolePolicy_missing_policy_name":                                             IAMGetRolePolicy_missing_policy_name,
		"IAMGetRolePolicy_non_existing_role":                                               IAMGetRolePolicy_non_existing_role,
		"IAMGetRolePolicy_non_existing_policy":                                             IAMGetRolePolicy_non_existing_policy,
		"IAMGetRolePolicy_success":                                                         IAMGetRolePolicy_success,
		"IAMDeleteRolePolicy_missing_role_name":                                            IAMDeleteRolePolicy_missing_role_name,
		"IAMDeleteRolePolicy_missing_policy_name":                                          IAMDeleteRolePolicy_missing_policy_name,
		"IAMDeleteRolePolicy_non_existing_role":                                            IAMDeleteRolePolicy_non_existing_role,
		"IAMDeleteRolePolicy_non_existing_policy":                                          IAMDeleteRolePolicy_non_existing_policy,
		"IAMDeleteRolePolicy_success":                                                      IAMDeleteRolePolicy_success,
		"IAMDeleteRolePolicy_blocks_role_deletion":                                         IAMDeleteRolePolicy_blocks_role_deletion,
		"IAMListRolePolicies_missing_role_name":                                            IAMListRolePolicies_missing_role_name,
		"IAMListRolePolicies_non_existing_role":                                            IAMListRolePolicies_non_existing_role,
		"IAMListRolePolicies_invalid_max_items":                                            IAMListRolePolicies_invalid_max_items,
		"IAMListRolePolicies_empty_result":                                                 IAMListRolePolicies_empty_result,
		"IAMListRolePolicies_success":                                                      IAMListRolePolicies_success,
		"IAMListRolePolicies_pagination":                                                   IAMListRolePolicies_pagination,
		"IAMCreateOpenIDConnectProvider_missing_url":                                       IAMCreateOpenIDConnectProvider_missing_url,
		"IAMCreateOpenIDConnectProvider_invalid_url":                                       IAMCreateOpenIDConnectProvider_invalid_url,
		"IAMCreateOpenIDConnectProvider_client_id_too_long":                                IAMCreateOpenIDConnectProvider_client_id_too_long,
		"IAMCreateOpenIDConnectProvider_too_many_client_ids":                               IAMCreateOpenIDConnectProvider_too_many_client_ids,
		"IAMCreateOpenIDConnectProvider_invalid_thumbprint":                                IAMCreateOpenIDConnectProvider_invalid_thumbprint,
		"IAMCreateOpenIDConnectProvider_duplicate_tag_keys":                                IAMCreateOpenIDConnectProvider_duplicate_tag_keys,
		"IAMCreateOpenIDConnectProvider_already_exists":                                    IAMCreateOpenIDConnectProvider_already_exists,
		"IAMCreateOpenIDConnectProvider_thumbprint_autofetch_communication_error":          IAMCreateOpenIDConnectProvider_thumbprint_autofetch_communication_error,
		"IAMCreateOpenIDConnectProvider_quota_exceeded":                                    IAMCreateOpenIDConnectProvider_quota_exceeded,
		"IAMCreateOpenIDConnectProvider_success":                                           IAMCreateOpenIDConnectProvider_success,
		"IAMCreateOpenIDConnectProvider_defaults":                                          IAMCreateOpenIDConnectProvider_defaults,
		"IAMCreateOpenIDConnectProvider_ip_literal_host":                                   IAMCreateOpenIDConnectProvider_ip_literal_host,
		"IAMCreateOpenIDConnectProvider_thumbprint_edge_cases":                             IAMCreateOpenIDConnectProvider_thumbprint_edge_cases,
		"IAMCreateOpenIDConnectProvider_trailing_slash_distinct_identity":                  IAMCreateOpenIDConnectProvider_trailing_slash_distinct_identity,
		"IAMGetOpenIDConnectProvider_missing_arn":                                          IAMGetOpenIDConnectProvider_missing_arn,
		"IAMGetOpenIDConnectProvider_invalid_arn":                                          IAMGetOpenIDConnectProvider_invalid_arn,
		"IAMGetOpenIDConnectProvider_non_existing":                                         IAMGetOpenIDConnectProvider_non_existing,
		"IAMGetOpenIDConnectProvider_success":                                              IAMGetOpenIDConnectProvider_success,
		"IAMListOpenIDConnectProviders_success":                                            IAMListOpenIDConnectProviders_success,
		"IAMDeleteOpenIDConnectProvider_missing_arn":                                       IAMDeleteOpenIDConnectProvider_missing_arn,
		"IAMDeleteOpenIDConnectProvider_non_existing":                                      IAMDeleteOpenIDConnectProvider_non_existing,
		"IAMDeleteOpenIDConnectProvider_success":                                           IAMDeleteOpenIDConnectProvider_success,
		"IAMDeleteOpenIDConnectProvider_not_idempotent":                                    IAMDeleteOpenIDConnectProvider_not_idempotent,
		"IAMAddClientIDToOpenIDConnectProvider_missing_arn":                                IAMAddClientIDToOpenIDConnectProvider_missing_arn,
		"IAMAddClientIDToOpenIDConnectProvider_missing_client_id":                          IAMAddClientIDToOpenIDConnectProvider_missing_client_id,
		"IAMAddClientIDToOpenIDConnectProvider_client_id_too_long":                         IAMAddClientIDToOpenIDConnectProvider_client_id_too_long,
		"IAMAddClientIDToOpenIDConnectProvider_non_existing_provider":                      IAMAddClientIDToOpenIDConnectProvider_non_existing_provider,
		"IAMAddClientIDToOpenIDConnectProvider_limit_exceeded":                             IAMAddClientIDToOpenIDConnectProvider_limit_exceeded,
		"IAMAddClientIDToOpenIDConnectProvider_success":                                    IAMAddClientIDToOpenIDConnectProvider_success,
		"IAMAddClientIDToOpenIDConnectProvider_idempotent_duplicate":                       IAMAddClientIDToOpenIDConnectProvider_idempotent_duplicate,
		"IAMRemoveClientIDFromOpenIDConnectProvider_missing_arn":                           IAMRemoveClientIDFromOpenIDConnectProvider_missing_arn,
		"IAMRemoveClientIDFromOpenIDConnectProvider_missing_client_id":                     IAMRemoveClientIDFromOpenIDConnectProvider_missing_client_id,
		"IAMRemoveClientIDFromOpenIDConnectProvider_client_id_too_long":                    IAMRemoveClientIDFromOpenIDConnectProvider_client_id_too_long,
		"IAMRemoveClientIDFromOpenIDConnectProvider_non_existing_provider":                 IAMRemoveClientIDFromOpenIDConnectProvider_non_existing_provider,
		"IAMRemoveClientIDFromOpenIDConnectProvider_success":                               IAMRemoveClientIDFromOpenIDConnectProvider_success,
		"IAMRemoveClientIDFromOpenIDConnectProvider_idempotent_absent":                     IAMRemoveClientIDFromOpenIDConnectProvider_idempotent_absent,
		"IAMUpdateOpenIDConnectProviderThumbprint_missing_arn":                             IAMUpdateOpenIDConnectProviderThumbprint_missing_arn,
		"IAMUpdateOpenIDConnectProviderThumbprint_missing_thumbprint_list":                 IAMUpdateOpenIDConnectProviderThumbprint_missing_thumbprint_list,
		"IAMUpdateOpenIDConnectProviderThumbprint_too_many_thumbprints":                    IAMUpdateOpenIDConnectProviderThumbprint_too_many_thumbprints,
		"IAMUpdateOpenIDConnectProviderThumbprint_wrong_length_thumbprint":                 IAMUpdateOpenIDConnectProviderThumbprint_wrong_length_thumbprint,
		"IAMUpdateOpenIDConnectProviderThumbprint_non_existing_provider":                   IAMUpdateOpenIDConnectProviderThumbprint_non_existing_provider,
		"IAMUpdateOpenIDConnectProviderThumbprint_success":                                 IAMUpdateOpenIDConnectProviderThumbprint_success,
		"IAMUpdateOpenIDConnectProviderThumbprint_boundary_max_thumbprints":                IAMUpdateOpenIDConnectProviderThumbprint_boundary_max_thumbprints,
		"IAMTagOpenIDConnectProvider_missing_arn":                                          IAMTagOpenIDConnectProvider_missing_arn,
		"IAMTagOpenIDConnectProvider_invalid_arn":                                          IAMTagOpenIDConnectProvider_invalid_arn,
		"IAMTagOpenIDConnectProvider_missing_tags":                                         IAMTagOpenIDConnectProvider_missing_tags,
		"IAMTagOpenIDConnectProvider_missing_tag_key":                                      IAMTagOpenIDConnectProvider_missing_tag_key,
		"IAMTagOpenIDConnectProvider_missing_tag_value":                                    IAMTagOpenIDConnectProvider_missing_tag_value,
		"IAMTagOpenIDConnectProvider_invalid_tags":                                         IAMTagOpenIDConnectProvider_invalid_tags,
		"IAMTagOpenIDConnectProvider_duplicate_tag_keys":                                   IAMTagOpenIDConnectProvider_duplicate_tag_keys,
		"IAMTagOpenIDConnectProvider_too_many_tags":                                        IAMTagOpenIDConnectProvider_too_many_tags,
		"IAMTagOpenIDConnectProvider_non_existing_provider":                                IAMTagOpenIDConnectProvider_non_existing_provider,
		"IAMTagOpenIDConnectProvider_invalid_tags_precede_lookup":                          IAMTagOpenIDConnectProvider_invalid_tags_precede_lookup,
		"IAMTagOpenIDConnectProvider_tag_limit_exceeded":                                   IAMTagOpenIDConnectProvider_tag_limit_exceeded,
		"IAMTagOpenIDConnectProvider_success":                                              IAMTagOpenIDConnectProvider_success,
		"IAMTagOpenIDConnectProvider_overwrites_existing_tag":                              IAMTagOpenIDConnectProvider_overwrites_existing_tag,
		"IAMTagOpenIDConnectProvider_isolated_per_provider":                                IAMTagOpenIDConnectProvider_isolated_per_provider,
		"IAMUntagOpenIDConnectProvider_missing_arn":                                        IAMUntagOpenIDConnectProvider_missing_arn,
		"IAMUntagOpenIDConnectProvider_invalid_arn":                                        IAMUntagOpenIDConnectProvider_invalid_arn,
		"IAMUntagOpenIDConnectProvider_missing_tag_keys":                                   IAMUntagOpenIDConnectProvider_missing_tag_keys,
		"IAMUntagOpenIDConnectProvider_invalid_tag_key":                                    IAMUntagOpenIDConnectProvider_invalid_tag_key,
		"IAMUntagOpenIDConnectProvider_too_many_tag_keys":                                  IAMUntagOpenIDConnectProvider_too_many_tag_keys,
		"IAMUntagOpenIDConnectProvider_non_existing_provider":                              IAMUntagOpenIDConnectProvider_non_existing_provider,
		"IAMUntagOpenIDConnectProvider_success":                                            IAMUntagOpenIDConnectProvider_success,
		"IAMUntagOpenIDConnectProvider_removal_is_idempotent":                              IAMUntagOpenIDConnectProvider_removal_is_idempotent,
		"IAMUntagOpenIDConnectProvider_case_sensitive_key":                                 IAMUntagOpenIDConnectProvider_case_sensitive_key,
		"IAMUntagOpenIDConnectProvider_removes_only_named_keys":                            IAMUntagOpenIDConnectProvider_removes_only_named_keys,
		"IAMListOpenIDConnectProviderTags_missing_arn":                                     IAMListOpenIDConnectProviderTags_missing_arn,
		"IAMListOpenIDConnectProviderTags_invalid_arn":                                     IAMListOpenIDConnectProviderTags_invalid_arn,
		"IAMListOpenIDConnectProviderTags_invalid_max_items":                               IAMListOpenIDConnectProviderTags_invalid_max_items,
		"IAMListOpenIDConnectProviderTags_invalid_max_items_format":                        IAMListOpenIDConnectProviderTags_invalid_max_items_format,
		"IAMListOpenIDConnectProviderTags_non_existing_provider":                           IAMListOpenIDConnectProviderTags_non_existing_provider,
		"IAMListOpenIDConnectProviderTags_empty_result":                                    IAMListOpenIDConnectProviderTags_empty_result,
		"IAMListOpenIDConnectProviderTags_success":                                         IAMListOpenIDConnectProviderTags_success,
		"IAMListOpenIDConnectProviderTags_pagination":                                      IAMListOpenIDConnectProviderTags_pagination,
		"IAMAssumeRole_missing_role_arn":                                                   IAMAssumeRole_missing_role_arn,
		"IAMAssumeRole_missing_role_session_name":                                          IAMAssumeRole_missing_role_session_name,
		"IAMAssumeRole_malformed_duration":                                                 IAMAssumeRole_malformed_duration,
		"IAMAssumeRole_wrong_version_is_invalid_action":                                    IAMAssumeRole_wrong_version_is_invalid_action,
		"IAMAssumeRole_incorrect_service_scope":                                            IAMAssumeRole_incorrect_service_scope,
		"IAMAssumeRole_no_auth":                                                            IAMAssumeRole_no_auth,
		"IAMAssumeRole_unknown_access_key":                                                 IAMAssumeRole_unknown_access_key,
		"IAMAssumeRole_invalid_credentials":                                                IAMAssumeRole_invalid_credentials,
		"IAMAssumeRole_invalid_parameters":                                                 IAMAssumeRole_invalid_parameters,
		"IAMAssumeRole_unsupported_parameters":                                             IAMAssumeRole_unsupported_parameters,
		"IAMAssumeRole_root_refused":                                                       IAMAssumeRole_root_refused,
		"IAMAssumeRole_role_arn_not_an_arn":                                                IAMAssumeRole_role_arn_not_an_arn,
		"IAMAssumeRole_mfa_not_supported":                                                  IAMAssumeRole_mfa_not_supported,
		"IAMAssumeRole_success":                                                            IAMAssumeRole_success,
		"IAMAssumeRole_response_wire_shape":                                                IAMAssumeRole_response_wire_shape,
		"IAMAssumeRole_session_token_size_fields":                                          IAMAssumeRole_session_token_size_fields,
		"IAMAssumeRole_minimum_session_token_size":                                         IAMAssumeRole_minimum_session_token_size,
		"IAMAssumeRole_minimum_session_token_size_invalid":                                 IAMAssumeRole_minimum_session_token_size_invalid,
		"IAMAssumeRole_presigned_url":                                                      IAMAssumeRole_presigned_url,
		"IAMAssumeRole_unresolved_role_arn":                                                IAMAssumeRole_unresolved_role_arn,
		"IAMAssumeRole_account_trust_requires_identity_policy":                             IAMAssumeRole_account_trust_requires_identity_policy,
		"IAMAssumeRole_direct_trust_needs_no_identity_policy":                              IAMAssumeRole_direct_trust_needs_no_identity_policy,
		"IAMAssumeRole_explicit_deny":                                                      IAMAssumeRole_explicit_deny,
		"IAMAssumeRole_trust_statement_must_cover_the_caller":                              IAMAssumeRole_trust_statement_must_cover_the_caller,
		"IAMAssumeRole_identity_policy_resource_scoping":                                   IAMAssumeRole_identity_policy_resource_scoping,
		"IAMAssumeRole_external_id":                                                        IAMAssumeRole_external_id,
		"IAMAssumeRole_role_session_name_condition":                                        IAMAssumeRole_role_session_name_condition,
		"IAMAssumeRole_trust_policy_principal_conditions":                                  IAMAssumeRole_trust_policy_principal_conditions,
		"IAMAssumeRole_identity_policy_conditions":                                         IAMAssumeRole_identity_policy_conditions,
		"IAMAssumeRole_duration":                                                           IAMAssumeRole_duration,
		"IAMAssumeRole_session_policy":                                                     IAMAssumeRole_session_policy,
		"IAMAssumeRole_session_policy_documents":                                           IAMAssumeRole_session_policy_documents,
		"IAMAssumeRole_error_precedence":                                                   IAMAssumeRole_error_precedence,
		"IAMAssumeRole_role_chaining":                                                      IAMAssumeRole_role_chaining,
		"IAMAssumeRole_role_chaining_session_policy":                                       IAMAssumeRole_role_chaining_session_policy,
		"IAMAssumeRole_role_chaining_duration_limit":                                       IAMAssumeRole_role_chaining_duration_limit,
		"IAMAssumeRole_session_of_deleted_role":                                            IAMAssumeRole_session_of_deleted_role,
		"IAMAssumeRole_trust_policy_update_takes_effect":                                   IAMAssumeRole_trust_policy_update_takes_effect,
		"IAMAssumeRole_revoke_older_sessions_control_plane":                                IAMAssumeRole_revoke_older_sessions_control_plane,
		"IAMAssumeRole_revoke_older_sessions_chaining_refused":                             IAMAssumeRole_revoke_older_sessions_chaining_refused,
		"IAMAssumeRole_revoke_older_sessions_chained_session_issued_after_cutoff":          IAMAssumeRole_revoke_older_sessions_chained_session_issued_after_cutoff,
		"IAMStatelessSession_token_carries_the_session":                                    IAMStatelessSession_token_carries_the_session,
		"IAMStatelessSession_not_capped":                                                   IAMStatelessSession_not_capped,
		"IAMStatelessSession_expired_token":                                                IAMStatelessSession_expired_token,
		"IAMStatelessSession_token_must_be_sealed_by_the_service":                          IAMStatelessSession_token_must_be_sealed_by_the_service,
		"IAMAssumeRoleWithWebIdentity_missing_role_arn":                                    IAMAssumeRoleWithWebIdentity_missing_role_arn,
		"IAMAssumeRoleWithWebIdentity_role_arn_too_short":                                  IAMAssumeRoleWithWebIdentity_role_arn_too_short,
		"IAMAssumeRoleWithWebIdentity_malformed_duration":                                  IAMAssumeRoleWithWebIdentity_malformed_duration,
		"IAMAssumeRoleWithWebIdentity_wrong_version_is_invalid_action":                     IAMAssumeRoleWithWebIdentity_wrong_version_is_invalid_action,
		"IAMAssumeRoleWithWebIdentity_malformed_token":                                     IAMAssumeRoleWithWebIdentity_malformed_token,
		"IAMAssumeRoleWithWebIdentity_duration_exceeds_role_max":                           IAMAssumeRoleWithWebIdentity_duration_exceeds_role_max,
		"IAMAssumeRoleWithWebIdentity_nonexistent_role":                                    IAMAssumeRoleWithWebIdentity_nonexistent_role,
		"IAMAssumeRoleWithWebIdentity_no_matching_principal":                               IAMAssumeRoleWithWebIdentity_no_matching_principal,
		"IAMAssumeRoleWithWebIdentity_no_issuer_match":                                     IAMAssumeRoleWithWebIdentity_no_issuer_match,
		"IAMAssumeRoleWithWebIdentity_condition_failed":                                    IAMAssumeRoleWithWebIdentity_condition_failed,
		"IAMAssumeRoleWithWebIdentity_explicit_deny":                                       IAMAssumeRoleWithWebIdentity_explicit_deny,
		"IAMAssumeRoleWithWebIdentity_audience_not_in_client_id_list":                      IAMAssumeRoleWithWebIdentity_audience_not_in_client_id_list,
		"IAMAssumeRoleWithWebIdentity_empty_client_id_list":                                IAMAssumeRoleWithWebIdentity_empty_client_id_list,
		"IAMAssumeRoleWithWebIdentity_idp_communication_error":                             IAMAssumeRoleWithWebIdentity_idp_communication_error,
		"IAMAssumeRoleWithWebIdentity_role_arn_path_mismatch":                              IAMAssumeRoleWithWebIdentity_role_arn_path_mismatch,
		"IAMAssumeRoleWithWebIdentity_policy_arns_rejected":                                IAMAssumeRoleWithWebIdentity_policy_arns_rejected,
		"IAMAssumeRoleWithWebIdentity_provider_id_rejected":                                IAMAssumeRoleWithWebIdentity_provider_id_rejected,
		"IAMAssumeRoleWithWebIdentity_session_policy_too_large":                            IAMAssumeRoleWithWebIdentity_session_policy_too_large,
		"IAMAssumeRoleWithWebIdentity_session_policy_invalid":                              IAMAssumeRoleWithWebIdentity_session_policy_invalid,
		"IAMAssumeRoleWithWebIdentity_minimum_session_token_size_invalid":                  IAMAssumeRoleWithWebIdentity_minimum_session_token_size_invalid,
		"IAMAssumeRoleWithWebIdentity_oaud_condition_matches":                              IAMAssumeRoleWithWebIdentity_oaud_condition_matches,
		"IAMAssumeRoleWithWebIdentity_oaud_condition_mismatch":                             IAMAssumeRoleWithWebIdentity_oaud_condition_mismatch,
		"IAMAssumeRoleWithWebIdentity_issuer_trailing_slash_mismatch":                      IAMAssumeRoleWithWebIdentity_issuer_trailing_slash_mismatch,
		"IAMAssumeRoleWithWebIdentity_issuer_scheme_mismatch":                              IAMAssumeRoleWithWebIdentity_issuer_scheme_mismatch,
		"IAMGetCallerIdentity_root_success":                                                IAMGetCallerIdentity_root_success,
		"IAMGetCallerIdentity_user_success":                                                IAMGetCallerIdentity_user_success,
		"IAMGetCallerIdentity_unknown_access_key":                                          IAMGetCallerIdentity_unknown_access_key,
		"IAMGetCallerIdentity_session_of_deleted_role":                                     IAMGetCallerIdentity_session_of_deleted_role,
		"IAMGetCallerIdentity_no_auth":                                                     IAMGetCallerIdentity_no_auth,
		"IAMGetCallerIdentity_wrong_version_is_invalid_action":                             IAMGetCallerIdentity_wrong_version_is_invalid_action,
		"IAMGetCallerIdentity_incorrect_service_scope":                                     IAMGetCallerIdentity_incorrect_service_scope,
		"IAMAccessControl_ImplicitDenyNoMatchingPolicy":                                    IAMAccessControl_ImplicitDenyNoMatchingPolicy,
		"IAMAccessControl_AllowGrantsMatchingRequest":                                      IAMAccessControl_AllowGrantsMatchingRequest,
		"IAMAccessControl_NonMatchingStatementDoesNotGrant":                                IAMAccessControl_NonMatchingStatementDoesNotGrant,
		"IAMAccessControl_ExplicitDenyOverridesAllow":                                      IAMAccessControl_ExplicitDenyOverridesAllow,
		"IAMAccessControl_MultipleStatementsEvaluatedIndependently":                        IAMAccessControl_MultipleStatementsEvaluatedIndependently,
		"IAMAccessControl_MultipleInlinePoliciesCombinedAllow":                             IAMAccessControl_MultipleInlinePoliciesCombinedAllow,
		"IAMAccessControl_MultipleInlinePoliciesExplicitDenyWins":                          IAMAccessControl_MultipleInlinePoliciesExplicitDenyWins,
		"IAMAccessControl_EffectNonMatchingAllowStillImplicitlyDenies":                     IAMAccessControl_EffectNonMatchingAllowStillImplicitlyDenies,
		"IAMAccessControl_EffectNonMatchingDenyDoesNotBlockUnrelatedAllow":                 IAMAccessControl_EffectNonMatchingDenyDoesNotBlockUnrelatedAllow,
		"IAMAccessControl_ActionMatchingVariants":                                          IAMAccessControl_ActionMatchingVariants,
		"IAMAccessControl_ActionAllowOneDenyAnotherByOmission":                             IAMAccessControl_ActionAllowOneDenyAnotherByOmission,
		"IAMAccessControl_ActionExplicitDenySubsetOfWildcardAllow":                         IAMAccessControl_ActionExplicitDenySubsetOfWildcardAllow,
		"IAMAccessControl_NotActionAllowGrantsEverythingExceptExcluded":                    IAMAccessControl_NotActionAllowGrantsEverythingExceptExcluded,
		"IAMAccessControl_NotActionDenyBlocksEverythingExceptExcluded":                     IAMAccessControl_NotActionDenyBlocksEverythingExceptExcluded,
		"IAMAccessControl_ResourceMatchingVariants":                                        IAMAccessControl_ResourceMatchingVariants,
		"IAMAccessControl_ResourceOneAllowedOneDeniedSameAction":                           IAMAccessControl_ResourceOneAllowedOneDeniedSameAction,
		"IAMAccessControl_ResourceWildcardRequiredForListAction":                           IAMAccessControl_ResourceWildcardRequiredForListAction,
		"IAMAccessControl_ResourceExplicitDenyOverridesBroaderAllow":                       IAMAccessControl_ResourceExplicitDenyOverridesBroaderAllow,
		"IAMAccessControl_NotResourceExcludesTarget":                                       IAMAccessControl_NotResourceExcludesTarget,
		"IAMAccessControl_NotResourceMultipleExcludedResources":                            IAMAccessControl_NotResourceMultipleExcludedResources,
		"IAMAccessControl_NotResourceWildcardExclusion":                                    IAMAccessControl_NotResourceWildcardExclusion,
		"IAMAccessControl_ConditionStringOperators":                                        IAMAccessControl_ConditionStringOperators,
		"IAMAccessControl_ConditionStringMultipleExpectedValuesOR":                         IAMAccessControl_ConditionStringMultipleExpectedValuesOR,
		"IAMAccessControl_ConditionArnOperators":                                           IAMAccessControl_ConditionArnOperators,
		"IAMAccessControl_ConditionIpAddressRealSourceIp":                                  IAMAccessControl_ConditionIpAddressRealSourceIp,
		"IAMAccessControl_ConditionIpAddressExplicitDenyOverridesBroaderAllow":             IAMAccessControl_ConditionIpAddressExplicitDenyOverridesBroaderAllow,
		"IAMAccessControl_ConditionMultipleContextKeysANDed":                               IAMAccessControl_ConditionMultipleContextKeysANDed,
		"IAMAccessControl_ConditionAllowMatchesDenyConditionDoesNotApply":                  IAMAccessControl_ConditionAllowMatchesDenyConditionDoesNotApply,
		"IAMAccessControl_ConditionAllowAndDenyBothMatchDenyWins":                          IAMAccessControl_ConditionAllowAndDenyBothMatchDenyWins,
		"IAMAccessControl_ConditionOneFailedConditionVoidsStatement":                       IAMAccessControl_ConditionOneFailedConditionVoidsStatement,
		"IAMAccessControl_ConditionNullPrincipalTag":                                       IAMAccessControl_ConditionNullPrincipalTag,
		"IAMAccessControl_ConditionIfExistsPrincipalTag":                                   IAMAccessControl_ConditionIfExistsPrincipalTag,
		"IAMAccessControl_ConditionResourceTagOnTarget":                                    IAMAccessControl_ConditionResourceTagOnTarget,
		"IAMAccessControl_ConditionRequestTagOnCreateUser":                                 IAMAccessControl_ConditionRequestTagOnCreateUser,
		"IAMAccessControl_ConditionCurrentTimeBroadWindow":                                 IAMAccessControl_ConditionCurrentTimeBroadWindow,
		"IAMAccessControl_ConditionNumericOperators":                                       IAMAccessControl_ConditionNumericOperators,
		"IAMAccessControl_ConditionDateOperators":                                          IAMAccessControl_ConditionDateOperators,
		"IAMAccessControl_ConditionBoolOperator":                                           IAMAccessControl_ConditionBoolOperator,
		"IAMAccessControl_ConditionNullOperatorClaim":                                      IAMAccessControl_ConditionNullOperatorClaim,
		"IAMAccessControl_ConditionBinaryEqualsOperator":                                   IAMAccessControl_ConditionBinaryEqualsOperator,
		"IAMAccessControl_ConditionForAnyValueOperator":                                    IAMAccessControl_ConditionForAnyValueOperator,
		"IAMAccessControl_ConditionForAllValuesOperator":                                   IAMAccessControl_ConditionForAllValuesOperator,
		"IAMAccessControl_ConditionIfExistsTrustClaim":                                     IAMAccessControl_ConditionIfExistsTrustClaim,
		"IAMAccessControl_ConditionMultipleOperatorBlocksANDedTrust":                       IAMAccessControl_ConditionMultipleOperatorBlocksANDedTrust,
		"IAMAccessControl_TrustPolicyFederatedExactMatchAllowed":                           IAMAccessControl_TrustPolicyFederatedExactMatchAllowed,
		"IAMAccessControl_TrustPolicyFederatedWrongProviderDenied":                         IAMAccessControl_TrustPolicyFederatedWrongProviderDenied,
		"IAMAccessControl_TrustPolicyFederatedArrayMatchesAny":                             IAMAccessControl_TrustPolicyFederatedArrayMatchesAny,
		"IAMAccessControl_TrustPolicyNonFederatedPrincipalsIgnored":                        IAMAccessControl_TrustPolicyNonFederatedPrincipalsIgnored,
		"IAMAccessControl_TrustPolicyStringEqualsSubjectExactAllowed":                      IAMAccessControl_TrustPolicyStringEqualsSubjectExactAllowed,
		"IAMAccessControl_TrustPolicyStringEqualsSubjectMismatchDenied":                    IAMAccessControl_TrustPolicyStringEqualsSubjectMismatchDenied,
		"IAMAccessControl_TrustPolicyStringLikeBranchWildcardAllowed":                      IAMAccessControl_TrustPolicyStringLikeBranchWildcardAllowed,
		"IAMAccessControl_TrustPolicyStringLikeTagSubjectDenied":                           IAMAccessControl_TrustPolicyStringLikeTagSubjectDenied,
		"IAMAccessControl_TrustPolicyAudienceCorrectAllowed":                               IAMAccessControl_TrustPolicyAudienceCorrectAllowed,
		"IAMAccessControl_TrustPolicyAudienceIncorrectDenied":                              IAMAccessControl_TrustPolicyAudienceIncorrectDenied,
		"IAMAccessControl_TrustPolicyMultipleAudiencesArrayAllowed":                        IAMAccessControl_TrustPolicyMultipleAudiencesArrayAllowed,
		"IAMAccessControl_TrustPolicyAudienceAndSubjectBothMustMatch":                      IAMAccessControl_TrustPolicyAudienceAndSubjectBothMustMatch,
		"IAMAccessControl_TrustPolicyExplicitDenyStatement":                                IAMAccessControl_TrustPolicyExplicitDenyStatement,
		"IAMAccessControl_TrustPolicyMultipleStatementsSecondGrants":                       IAMAccessControl_TrustPolicyMultipleStatementsSecondGrants,
		"IAMAccessControl_TrustPolicyMissingRequiredClaimDenied":                           IAMAccessControl_TrustPolicyMissingRequiredClaimDenied,
		"IAMAccessControl_UserInlinePolicyWorkflow":                                        IAMAccessControl_UserInlinePolicyWorkflow,
		"IAMAccessControl_UserPathScopedResourceGrantsOnlyMatchingPath":                    IAMAccessControl_UserPathScopedResourceGrantsOnlyMatchingPath,
		"IAMAccessControl_RolePermissionPolicyDoesNotAffectAssumptionDecision":             IAMAccessControl_RolePermissionPolicyDoesNotAffectAssumptionDecision,
		"IAMAccessControl_RoleTrustDenialIndependentOfPermissionPolicy":                    IAMAccessControl_RoleTrustDenialIndependentOfPermissionPolicy,
		"IAMAccessControl_CrossIdentity_UnrelatedRoleCannotBeAssumedViaWrongIssuer":        IAMAccessControl_CrossIdentity_UnrelatedRoleCannotBeAssumedViaWrongIssuer,
		"IAMAccessControl_CrossIdentity_AssumeRoleWithWebIdentityHasNoCallerIdentityCheck": IAMAccessControl_CrossIdentity_AssumeRoleWithWebIdentityHasNoCallerIdentityCheck,
		"PresignedAuth_security_token_with_permanent_credentials":                          PresignedAuth_security_token_with_permanent_credentials,
		"PresignedAuth_unsupported_algorithm":                                              PresignedAuth_unsupported_algorithm,
		"PresignedAuth_ECDSA_not_supported":                                                PresignedAuth_ECDSA_not_supported,
		"PresignedAuth_missing_signature_query_param":                                      PresignedAuth_missing_signature_query_param,
		"PresignedAuth_missing_credentials_query_param":                                    PresignedAuth_missing_credentials_query_param,
		"PresignedAuth_malformed_creds_invalid_parts":                                      PresignedAuth_malformed_creds_invalid_parts,
		"PresignedAuth_creds_invalid_terminal":                                             PresignedAuth_creds_invalid_terminal,
		"PresignedAuth_creds_incorrect_service":                                            PresignedAuth_creds_incorrect_service,
		"PresignedAuth_creds_incorrect_region":                                             PresignedAuth_creds_incorrect_region,
		"PresignedAuth_creds_invalid_date":                                                 PresignedAuth_creds_invalid_date,
		"PresignedAuth_missing_date_query":                                                 PresignedAuth_missing_date_query,
		"PresignedAuth_dates_mismatch":                                                     PresignedAuth_dates_mismatch,
		"PresignedAuth_non_existing_access_key_id":                                         PresignedAuth_non_existing_access_key_id,
		"PresignedAuth_missing_signed_headers_query_param":                                 PresignedAuth_missing_signed_headers_query_param,
		"PresignedAuth_unsigned_required_header":                                           PresignedAuth_unsigned_required_header,
		"PresignedAuth_unsigned_non_required_header":                                       PresignedAuth_unsigned_non_required_header,
		"PresignedAuth_missing_expiration_query_param":                                     PresignedAuth_missing_expiration_query_param,
		"PresignedAuth_invalid_expiration_query_param":                                     PresignedAuth_invalid_expiration_query_param,
		"PresignedAuth_negative_expiration_query_param":                                    PresignedAuth_negative_expiration_query_param,
		"PresignedAuth_exceeding_expiration_query_param":                                   PresignedAuth_exceeding_expiration_query_param,
		"PresignedAuth_expired_request":                                                    PresignedAuth_expired_request,
		"PresignedAuth_not_yet_valid_request":                                              PresignedAuth_not_yet_valid_request,
		"PresignedAuth_incorrect_secret_key":                                               PresignedAuth_incorrect_secret_key,
		"PresignedAuth_sigv2_not_supported":                                                PresignedAuth_sigv2_not_supported,
		"PresignedAuth_PutObject_success":                                                  PresignedAuth_PutObject_success,
		"PresignedAuth_PutObject_strips_aws_chunked_content_encoding":                      PresignedAuth_PutObject_strips_aws_chunked_content_encoding,
		"PresignedAuth_CopyObject_strips_aws_chunked_content_encoding":                     PresignedAuth_CopyObject_strips_aws_chunked_content_encoding,
		"PresignedAuth_CreateMultipartUpload_strips_aws_chunked_content_encoding":          PresignedAuth_CreateMultipartUpload_strips_aws_chunked_content_encoding,
		"PutObject_missing_object_lock_retention_config":                                   PutObject_missing_object_lock_retention_config,
		"PutObject_name_too_long":                                                          PutObject_name_too_long,
		"PutObject_with_object_lock":                                                       PutObject_with_object_lock,
		"PutObject_missing_bucket_lock":                                                    PutObject_missing_bucket_lock,
		"PutObject_invalid_legal_hold":                                                     PutObject_invalid_legal_hold,
		"PutObject_invalid_object_lock_mode":                                               PutObject_invalid_object_lock_mode,
		"PutObject_object_lock_checksum_required":                                          PutObject_object_lock_checksum_required,
		"PutObject_default_retention_checksum_required":                                    PutObject_default_retention_checksum_required,
		"PutObject_past_retain_until_date":                                                 PutObject_past_retain_until_date,
		"PutObject_invalid_retain_until_date":                                              PutObject_invalid_retain_until_date,
		"PutObject_object_lock_headers_validation":                                         PutObject_object_lock_headers_validation,
		"PutObject_conditional_writes":                                                     PutObject_conditional_writes,
		"PutObject_should_combine_metadata":                                                PutObject_should_combine_metadata,
		"PutObject_md5":                                                                    PutObject_md5,
		"PutObject_long_metadata":                                                          PutObject_long_metadata,
		"PutObject_with_metadata":                                                          PutObject_with_metadata,
		"PutObject_invalid_website_redirect_location":                                      PutObject_invalid_website_redirect_location,
		"PutObject_invalid_credentials":                                                    PutObject_invalid_credentials,
		"PutObject_checksum_algorithm_and_header_mismatch":                                 PutObject_checksum_algorithm_and_header_mismatch,
		"PutObject_multiple_checksum_headers":                                              PutObject_multiple_checksum_headers,
		"PutObject_invalid_checksum_header":                                                PutObject_invalid_checksum_header,
		"PutObject_incorrect_checksums":                                                    PutObject_incorrect_checksums,
		"PutObject_default_checksum":                                                       PutObject_default_checksum,
		"PutObject_data_integrity_etag":                                                    PutObject_data_integrity_etag,
		"PutObject_dir_object_data_integrity_etag":                                         PutObject_dir_object_data_integrity_etag,
		"PutObject_dir_object_default_checksum":                                            PutObject_dir_object_default_checksum,
		"PutObject_checksums_success":                                                      PutObject_checksums_success,
		"PutObject_dir_object_checksums_success":                                           PutObject_dir_object_checksums_success,
		"PresignedAuth_Put_GetObject_with_data":                                            PresignedAuth_Put_GetObject_with_data,
		"PresignedAuth_Put_GetObject_with_UTF8_chars":                                      PresignedAuth_Put_GetObject_with_UTF8_chars,
		"PresignedAuth_UploadPart":                                                         PresignedAuth_UploadPart,
		"PresignedAuth_PutObject_multipart_form_data_body":                                 PresignedAuth_PutObject_multipart_form_data_body,
		"PresignedAuth_absolute_form_request_target":                                       PresignedAuth_absolute_form_request_target,
		"PresignedAuth_absolute_form_another_bucket_host":                                  PresignedAuth_absolute_form_another_bucket_host,
		"PresignedAuth_absolute_form_another_host":                                         PresignedAuth_absolute_form_another_host,
		"PresignedAuth_absolute_form_userinfo_host":                                        PresignedAuth_absolute_form_userinfo_host,
		"PresignedAuth_userinfo_host_header":                                               PresignedAuth_userinfo_host_header,
		"PresignedAuth_absolute_form_empty_host":                                           PresignedAuth_absolute_form_empty_host,
		"PresignedAuth_absolute_form_non_http_scheme":                                      PresignedAuth_absolute_form_non_http_scheme,
		"PresignedAuth_origin_form_another_bucket_host":                                    PresignedAuth_origin_form_another_bucket_host,
		"CreateBucket_invalid_bucket_name":                                                 CreateBucket_invalid_bucket_name,
		"CreateBucket_existing_bucket":                                                     CreateBucket_existing_bucket,
		"CreateBucket_owned_by_you":                                                        CreateBucket_owned_by_you,
		"CreateBucket_invalid_ownership":                                                   CreateBucket_invalid_ownership,
		"CreateBucket_ownership_with_acl":                                                  CreateBucket_ownership_with_acl,
		"CreateBucket_as_user":                                                             CreateBucket_as_user,
		"CreateBucket_success":                                                             CreateBucket_success,
		"CreateBucket_default_acl":                                                         CreateBucket_default_acl,
		"CreateBucket_non_default_acl":                                                     CreateBucket_non_default_acl,
		"CreateBucket_private_canned_acl":                                                  CreateBucket_private_canned_acl,
		"CreateBucket_private_canned_acl_bucket_owner_enforced_ownership":                  CreateBucket_private_canned_acl_bucket_owner_enforced_ownership,
		"CreateBucket_default_object_lock":                                                 CreateBucket_default_object_lock,
		"CreateBucket_invalid_location_constraint":                                         CreateBucket_invalid_location_constraint,
		"CreateBucket_long_tags":                                                           CreateBucket_long_tags,
		"CreateBucket_invalid_tags":                                                        CreateBucket_invalid_tags,
		"CreateBucket_duplicate_keys":                                                      CreateBucket_duplicate_keys,
		"CreateBucket_tag_count_limit":                                                     CreateBucket_tag_count_limit,
		"CreateBucket_invalid_canned_acl":                                                  CreateBucket_invalid_canned_acl,
		"CreateBucket_body_size_limit":                                                     CreateBucket_body_size_limit,
		"HeadBucket_non_existing_bucket":                                                   HeadBucket_non_existing_bucket,
		"HeadBucket_success":                                                               HeadBucket_success,
		"ListBuckets_as_user":                                                              ListBuckets_as_user,
		"ListBuckets_as_admin":                                                             ListBuckets_as_admin,
		"ListBuckets_with_prefix":                                                          ListBuckets_with_prefix,
		"ListBuckets_invalid_max_buckets":                                                  ListBuckets_invalid_max_buckets,
		"ListBuckets_invalid_bucket_region":                                                ListBuckets_invalid_bucket_region,
		"ListBuckets_bucket_region":                                                        ListBuckets_bucket_region,
		"ListBuckets_truncated":                                                            ListBuckets_truncated,
		"ListBuckets_success":                                                              ListBuckets_success,
		"ListBuckets_empty_success":                                                        ListBuckets_empty_success,
		"DeleteBucket_non_existing_bucket":                                                 DeleteBucket_non_existing_bucket,
		"DeleteBucket_non_empty_bucket":                                                    DeleteBucket_non_empty_bucket,
		"DeleteBucket_incorrect_expected_bucket_owner":                                     DeleteBucket_incorrect_expected_bucket_owner,
		"DeleteBucket_success_status_code":                                                 DeleteBucket_success_status_code,
		"PutBucketOwnershipControls_non_existing_bucket":                                   PutBucketOwnershipControls_non_existing_bucket,
		"PutBucketOwnershipControls_multiple_rules":                                        PutBucketOwnershipControls_multiple_rules,
		"PutBucketOwnershipControls_invalid_ownership":                                     PutBucketOwnershipControls_invalid_ownership,
		"PutBucketOwnershipControls_empty_rules":                                           PutBucketOwnershipControls_empty_rules,
		"PutBucketOwnershipControls_success":                                               PutBucketOwnershipControls_success,
		"PutBucketOwnershipControls_body_size_limit":                                       PutBucketOwnershipControls_body_size_limit,
		"GetBucketOwnershipControls_non_existing_bucket":                                   GetBucketOwnershipControls_non_existing_bucket,
		"GetBucketOwnershipControls_default_ownership":                                     GetBucketOwnershipControls_default_ownership,
		"GetBucketOwnershipControls_success":                                               GetBucketOwnershipControls_success,
		"DeleteBucketOwnershipControls_non_existing_bucket":                                DeleteBucketOwnershipControls_non_existing_bucket,
		"DeleteBucketOwnershipControls_success":                                            DeleteBucketOwnershipControls_success,
		"PutBucketTagging_non_existing_bucket":                                             PutBucketTagging_non_existing_bucket,
		"PutBucketTagging_long_tags":                                                       PutBucketTagging_long_tags,
		"PutBucketTagging_invalid_tags":                                                    PutBucketTagging_invalid_tags,
		"PutBucketTagging_duplicate_keys":                                                  PutBucketTagging_duplicate_keys,
		"PutBucketTagging_tag_count_limit":                                                 PutBucketTagging_tag_count_limit,
		"PutBucketTagging_invalid_tag_error_fields":                                        PutBucketTagging_invalid_tag_error_fields,
		"PutBucketTagging_multibyte_tags":                                                  PutBucketTagging_multibyte_tags,
		"PutBucketTagging_success":                                                         PutBucketTagging_success,
		"PutBucketTagging_success_status":                                                  PutBucketTagging_success_status,
		"PutBucketTagging_body_size_limit":                                                 PutBucketTagging_body_size_limit,
		"GetBucketTagging_non_existing_bucket":                                             GetBucketTagging_non_existing_bucket,
		"GetBucketTagging_unset_tags":                                                      GetBucketTagging_unset_tags,
		"GetBucketTagging_success":                                                         GetBucketTagging_success,
		"DeleteBucketTagging_non_existing_object":                                          DeleteBucketTagging_non_existing_object,
		"DeleteBucketTagging_success_status":                                               DeleteBucketTagging_success_status,
		"DeleteBucketTagging_success":                                                      DeleteBucketTagging_success,
		"GetBucketLocation_success":                                                        GetBucketLocation_success,
		"GetBucketLocation_non_exist":                                                      GetBucketLocation_non_exist,
		"GetBucketLocation_no_access":                                                      GetBucketLocation_no_access,
		"PutObject_non_existing_bucket":                                                    PutObject_non_existing_bucket,
		"PutObject_special_chars":                                                          PutObject_special_chars,
		"PutObject_aborted_plain_body":                                                     PutObject_aborted_plain_body,
		"PutObject_plain_body_with_decoded_length":                                         PutObject_plain_body_with_decoded_length,
		"UploadPart_plain_body_with_decoded_length":                                        UploadPart_plain_body_with_decoded_length,
		"UploadPart_concurrent_abort":                                                      UploadPart_concurrent_abort,
		"UploadPart_concurrent_complete":                                                   UploadPart_concurrent_complete,
		"PutObject_plain_stores_aws_chunked_content_encoding":                              PutObject_plain_stores_aws_chunked_content_encoding,
		"PutObject_unsigned_payload_with_aws_chunked_content_encoding":                     PutObject_unsigned_payload_with_aws_chunked_content_encoding,
		"PutObject_tagging":                                                                PutObject_tagging,
		"PutObject_tagging_invalid_argument_value":                                         PutObject_tagging_invalid_argument_value,
		"PutObject_success":                                                                PutObject_success,
		"PutObject_default_content_type":                                                   PutObject_default_content_type,
		"PutObject_multipart_form_data_body":                                               PutObject_multipart_form_data_body,
		"PutObject_overwrite_resets_attributes":                                            PutObject_overwrite_resets_attributes,
		"PutObject_overwrite_multipart_object":                                             PutObject_overwrite_multipart_object,
		"PutObject_dir_object_overwrite_resets_attributes":                                 PutObject_dir_object_overwrite_resets_attributes,
		"PutObject_invalid_object_names":                                                   PutObject_invalid_object_names,
		"PutObject_dot_segment_object_names":                                               PutObject_dot_segment_object_names,
		"PutObject_empty_segment_object_names":                                             PutObject_empty_segment_object_names,
		"PutObject_object_acl_not_supported":                                               PutObject_object_acl_not_supported,
		"PutObject_false_negative_object_names":                                            PutObject_false_negative_object_names,
		"PutObject_racey_success":                                                          PutObject_racey_success,
		"HeadObject_non_existing_object":                                                   HeadObject_non_existing_object,
		"HeadObject_invalid_part_number":                                                   HeadObject_invalid_part_number,
		"HeadObject_directory_object_noslash":                                              HeadObject_directory_object_noslash,
		"HeadObject_non_existing_dir_object":                                               HeadObject_non_existing_dir_object,
		"HeadObject_incidental_dir_object":                                                 HeadObject_incidental_dir_object,
		"HeadObject_name_too_long":                                                         HeadObject_name_too_long,
		"HeadObject_invalid_parent_dir":                                                    HeadObject_invalid_parent_dir,
		"HeadObject_with_range":                                                            HeadObject_with_range,
		"HeadObject_by_range_resp_status":                                                  HeadObject_by_range_resp_status,
		"HeadObject_zero_len_with_range":                                                   HeadObject_zero_len_with_range,
		"HeadObject_dir_with_range":                                                        HeadObject_dir_with_range,
		"HeadObject_conditional_reads":                                                     HeadObject_conditional_reads,
		"HeadObject_conditional_reads_date_formats":                                        HeadObject_conditional_reads_date_formats,
		"HeadObject_not_modified_headers":                                                  HeadObject_not_modified_headers,
		"HeadObject_not_enabled_checksum_mode":                                             HeadObject_not_enabled_checksum_mode,
		"HeadObject_checksums":                                                             HeadObject_checksums,
		"HeadObject_ranged_with_checksum_mode":                                             HeadObject_ranged_with_checksum_mode,
		"HeadObject_success":                                                               HeadObject_success,
		"HeadObject_overrides_success":                                                     HeadObject_overrides_success,
		"HeadObject_overrides_presign_success":                                             HeadObject_overrides_presign_success,
		"HeadObject_overrides_fail_public":                                                 HeadObject_overrides_fail_public,
		"HeadObject_range_and_part_number":                                                 HeadObject_range_and_part_number,
		"HeadObject_mp_part_number_exceeds_parts_count":                                    HeadObject_mp_part_number_exceeds_parts_count,
		"HeadObject_mp_part_number_success":                                                HeadObject_mp_part_number_success,
		"HeadObject_mp_part_number_resp_status":                                            HeadObject_mp_part_number_resp_status,
		"HeadObject_empty_version_id":                                                      HeadObject_empty_version_id,
		"HeadObject_non_mp_part_number_1_success":                                          HeadObject_non_mp_part_number_1_success,
		"HeadObject_empty_object_part_number_1":                                            HeadObject_empty_object_part_number_1,
		"GetObjectAttributes_non_existing_bucket":                                          GetObjectAttributes_non_existing_bucket,
		"GetObjectAttributes_non_existing_object":                                          GetObjectAttributes_non_existing_object,
		"GetObjectAttributes_invalid_attrs":                                                GetObjectAttributes_invalid_attrs,
		"GetObjectAttributes_invalid_parent":                                               GetObjectAttributes_invalid_parent,
		"GetObjectAttributes_invalid_single_attribute":                                     GetObjectAttributes_invalid_single_attribute,
		"GetObjectAttributes_empty_attrs":                                                  GetObjectAttributes_empty_attrs,
		"GetObjectAttributes_existing_object":                                              GetObjectAttributes_existing_object,
		"GetObjectAttributes_checksums":                                                    GetObjectAttributes_checksums,
		"GetObjectAttributes_multipart_parts_count":                                        GetObjectAttributes_multipart_parts_count,
		"GetObjectAttributes_empty_version_id":                                             GetObjectAttributes_empty_version_id,
		"GetObject_non_existing_key":                                                       GetObject_non_existing_key,
		"GetObject_directory_object_noslash":                                               GetObject_directory_object_noslash,
		"GetObject_with_range":                                                             GetObject_with_range,
		"GetObject_zero_len_with_range":                                                    GetObject_zero_len_with_range,
		"GetObject_dir_with_range":                                                         GetObject_dir_with_range,
		"GetObject_invalid_parent":                                                         GetObject_invalid_parent,
		"GetObject_large_object":                                                           GetObject_large_object,
		"GetObject_conditional_reads":                                                      GetObject_conditional_reads,
		"GetObject_conditional_reads_date_formats":                                         GetObject_conditional_reads_date_formats,
		"GetObject_conditional_reads_repeated_header_lines":                                GetObject_conditional_reads_repeated_header_lines,
		"GetObject_not_modified_headers":                                                   GetObject_not_modified_headers,
		"GetObject_not_enabled_checksum_mode":                                              GetObject_not_enabled_checksum_mode,
		"GetObject_checksums":                                                              GetObject_checksums,
		"GetObject_dir_object_checksum":                                                    GetObject_dir_object_checksum,
		"GetObject_ranged_with_checksum_mode":                                              GetObject_ranged_with_checksum_mode,
		"GetObject_success":                                                                GetObject_success,
		"GetObject_directory_success":                                                      GetObject_directory_success,
		"GetObject_by_range_resp_status":                                                   GetObject_by_range_resp_status,
		"GetObject_non_existing_dir_object":                                                GetObject_non_existing_dir_object,
		"GetObject_incidental_dir_object":                                                  GetObject_incidental_dir_object,
		"GetObject_overrides_success":                                                      GetObject_overrides_success,
		"GetObject_overrides_presign_success":                                              GetObject_overrides_presign_success,
		"GetObject_overrides_fail_public":                                                  GetObject_overrides_fail_public,
		"GetObject_invalid_part_number":                                                    GetObject_invalid_part_number,
		"GetObject_range_and_part_number":                                                  GetObject_range_and_part_number,
		"GetObject_mp_part_number_exceeds_parts_count":                                     GetObject_mp_part_number_exceeds_parts_count,
		"GetObject_mp_part_number_success":                                                 GetObject_mp_part_number_success,
		"GetObject_mp_part_number_resp_status":                                             GetObject_mp_part_number_resp_status,
		"GetObject_non_mp_part_number_1_success":                                           GetObject_non_mp_part_number_1_success,
		"GetObject_empty_object_part_number_1":                                             GetObject_empty_object_part_number_1,
		"GetObject_empty_version_id":                                                       GetObject_empty_version_id,
		"ListObjects_non_existing_bucket":                                                  ListObjects_non_existing_bucket,
		"ListObjects_with_prefix":                                                          ListObjects_with_prefix,
		"ListObjects_truncated":                                                            ListObjects_truncated,
		"ListObjects_truncated_with_delimiter":                                             ListObjects_truncated_with_delimiter,
		"ListObjects_paginated":                                                            ListObjects_paginated,
		"ListObjects_invalid_max_keys":                                                     ListObjects_invalid_max_keys,
		"ListObjects_start_after":                                                          ListObjects_start_after,
		"ListObjects_max_keys_0":                                                           ListObjects_max_keys_0,
		"ListObjects_delimiter":                                                            ListObjects_delimiter,
		"ListObjects_max_keys_none":                                                        ListObjects_max_keys_none,
		"ListObjects_marker_not_from_obj_list":                                             ListObjects_marker_not_from_obj_list,
		"ListObjects_list_all_objs":                                                        ListObjects_list_all_objs,
		"ListObjects_nested_dir_file_objs":                                                 ListObjects_nested_dir_file_objs,
		"ListObjects_check_owner":                                                          ListObjects_check_owner,
		"ListObjects_non_truncated_common_prefixes":                                        ListObjects_non_truncated_common_prefixes,
		"ListObjects_should_not_list_pending_mps":                                          ListObjects_should_not_list_pending_mps,
		"ListObjects_mp_masking_with_marker":                                               ListObjects_mp_masking_with_marker,
		"ListObjects_mp_masking_truncation":                                                ListObjects_mp_masking_truncation,
		"ListObjects_mp_masking_delimiter":                                                 ListObjects_mp_masking_delimiter,
		"ListObjects_url_encoding":                                                         ListObjects_url_encoding,
		"ListObjectsV2_non_truncated_common_prefixes":                                      ListObjectsV2_non_truncated_common_prefixes,
		"ListObjectsV2_invalid_parent_prefix":                                              ListObjectsV2_invalid_parent_prefix,
		"ListObjectsV2_should_not_list_pending_mps":                                        ListObjectsV2_should_not_list_pending_mps,
		"ListObjectsV2_mp_masking_start_after":                                             ListObjectsV2_mp_masking_start_after,
		"ListObjectsV2_mp_masking_truncation":                                              ListObjectsV2_mp_masking_truncation,
		"ListObjectsV2_mp_masking_delimiter":                                               ListObjectsV2_mp_masking_delimiter,
		"ListObjectsV2_ignores_request_body":                                               ListObjectsV2_ignores_request_body,
		"ListObjects_with_checksum":                                                        ListObjects_with_checksum,
		"ListObjectsV2_start_after":                                                        ListObjectsV2_start_after,
		"ListObjectsV2_both_start_after_and_continuation_token":                            ListObjectsV2_both_start_after_and_continuation_token,
		"ListObjectsV2_start_after_not_in_list":                                            ListObjectsV2_start_after_not_in_list,
		"ListObjectsV2_start_after_empty_result":                                           ListObjectsV2_start_after_empty_result,
		"ListObjectsV2_start_after_continuation_token":                                     ListObjectsV2_start_after_continuation_token,
		"ListObjectsV2_both_delimiter_and_prefix":                                          ListObjectsV2_both_delimiter_and_prefix,
		"ListObjectsV2_single_dir_object_with_delim_and_prefix":                            ListObjectsV2_single_dir_object_with_delim_and_prefix,
		"ListObjectsV2_truncated_common_prefixes":                                          ListObjectsV2_truncated_common_prefixes,
		"ListObjectsV2_all_objs_max_keys":                                                  ListObjectsV2_all_objs_max_keys,
		"ListObjectsV2_max_keys_0":                                                         ListObjectsV2_max_keys_0,
		"ListObjectsV2_list_all_objs":                                                      ListObjectsV2_list_all_objs,
		"ListObjectsV2_full_pagination":                                                    ListObjectsV2_full_pagination,
		"ListObjectsV2_pagination_with_delimiter":                                          ListObjectsV2_pagination_with_delimiter,
		"ListObjectsV2_url_encoding":                                                       ListObjectsV2_url_encoding,
		"ListObjectsV2_with_owner":                                                         ListObjectsV2_with_owner,
		"ListObjectsV2_with_checksum":                                                      ListObjectsV2_with_checksum,
		"ListObjectVersions_VD_success":                                                    ListObjectVersions_VD_success,
		"ListObjectVersions_VD_key_marker":                                                 ListObjectVersions_VD_key_marker,
		"ListObjectVersions_VD_max_keys_0":                                                 ListObjectVersions_VD_max_keys_0,
		"DeleteObject_non_existing_object":                                                 DeleteObject_non_existing_object,
		"DeleteObject_directory_object_noslash":                                            DeleteObject_directory_object_noslash,
		"DeleteObject_non_empty_dir_obj":                                                   DeleteObject_non_empty_dir_obj,
		"DeleteObject_conditional_writes":                                                  DeleteObject_conditional_writes,
		"DeleteObject_conditional_wildcard":                                                DeleteObject_conditional_wildcard,
		"DeleteObject_conditional_non_existing_object":                                     DeleteObject_conditional_non_existing_object,
		"DeleteObject_conditional_with_version_id":                                         DeleteObject_conditional_with_version_id,
		"DeleteObject_conditional_date_formats":                                            DeleteObject_conditional_date_formats,
		"DeleteObject_conditional_size_formats":                                            DeleteObject_conditional_size_formats,
		"DeleteObject_conditional_invalid_values":                                          DeleteObject_conditional_invalid_values,
		"DeleteObject_name_too_long":                                                       DeleteObject_name_too_long,
		"CopyObject_overwrite_same_dir_object":                                             CopyObject_overwrite_same_dir_object,
		"CopyObject_overwrite_same_file_object":                                            CopyObject_overwrite_same_file_object,
		"CompleteMultipartUpload_overwrite_dir_obj":                                        CompleteMultipartUpload_overwrite_dir_obj,
		"CompleteMultipartUpload_overwrite_dir_obj_delete_marker":                          CompleteMultipartUpload_overwrite_dir_obj_delete_marker,
		"ObjectTagging_trailing_slash_counterpart":                                         ObjectTagging_trailing_slash_counterpart,
		"ObjectLock_trailing_slash_counterpart":                                            ObjectLock_trailing_slash_counterpart,
		"DeleteObject_non_existing_dir_object":                                             DeleteObject_non_existing_dir_object,
		"DeleteObject_directory_object":                                                    DeleteObject_directory_object,
		"DeleteObject_success":                                                             DeleteObject_success,
		"DeleteObject_success_status_code":                                                 DeleteObject_success_status_code,
		"DeleteObject_empty_version_id":                                                    DeleteObject_empty_version_id,
		"DeleteObject_incorrect_expected_bucket_owner":                                     DeleteObject_incorrect_expected_bucket_owner,
		"DeleteObject_expected_bucket_owner":                                               DeleteObject_expected_bucket_owner,
		"DeleteObjects_non_existing_bucket":                                                DeleteObjects_non_existing_bucket,
		"DeleteObjects_empty_input":                                                        DeleteObjects_empty_input,
		"DeleteObjects_non_existing_objects":                                               DeleteObjects_non_existing_objects,
		"DeleteObjects_success":                                                            DeleteObjects_success,
		"DeleteObjects_quiet_mode":                                                         DeleteObjects_quiet_mode,
		"DeleteObjects_conditional":                                                        DeleteObjects_conditional,
		"DeleteObjects_conditional_last_modified_time":                                     DeleteObjects_conditional_last_modified_time,
		"DeleteObjects_last_modified_time_formats":                                         DeleteObjects_last_modified_time_formats,
		"DeleteObjects_invalid_last_modified_time":                                         DeleteObjects_invalid_last_modified_time,
		"DeleteObjects_key_limit":                                                          DeleteObjects_key_limit,
		"DeleteObjects_invalid_object_keys":                                                DeleteObjects_invalid_object_keys,
		"DeleteObjects_body_size_limit":                                                    DeleteObjects_body_size_limit,
		"DeleteObjects_iam_mixed_denials_and_success":                                      DeleteObjects_iam_mixed_denials_and_success,
		"DeleteObjects_iam_all_access_denied":                                              DeleteObjects_iam_all_access_denied,
		"DeleteObjects_iam_all_locked":                                                     DeleteObjects_iam_all_locked,
		"CopyObject_non_existing_dst_bucket":                                               CopyObject_non_existing_dst_bucket,
		"CopyObject_not_owned_source_bucket":                                               CopyObject_not_owned_source_bucket,
		"CopyObject_incorrect_expected_bucket_owner":                                       CopyObject_incorrect_expected_bucket_owner,
		"CopyObject_expected_bucket_owner":                                                 CopyObject_expected_bucket_owner,
		"CopyObject_copy_to_itself":                                                        CopyObject_copy_to_itself,
		"CopyObject_copy_to_itself_invalid_directive":                                      CopyObject_copy_to_itself_invalid_directive,
		"CopyObject_should_replace_tagging":                                                CopyObject_should_replace_tagging,
		"CopyObject_should_copy_tagging":                                                   CopyObject_should_copy_tagging,
		"CopyObject_invalid_tagging_directive":                                             CopyObject_invalid_tagging_directive,
		"CopyObject_range_headers":                                                         CopyObject_range_headers,
		"CopyObject_long_metadata":                                                         CopyObject_long_metadata,
		"CopyObject_to_itself_with_new_metadata":                                           CopyObject_to_itself_with_new_metadata,
		"CopyObject_copy_source_starting_with_slash":                                       CopyObject_copy_source_starting_with_slash,
		"CopyObject_invalid_copy_source":                                                   CopyObject_invalid_copy_source,
		"CopyObject_copy_source_encoded_version_id_separator":                              CopyObject_copy_source_encoded_version_id_separator,
		"CopyObject_dot_segment_object_names":                                              CopyObject_dot_segment_object_names,
		"CopyObject_non_existing_dir_object":                                               CopyObject_non_existing_dir_object,
		"CopyObject_should_copy_meta_props":                                                CopyObject_should_copy_meta_props,
		"CopyObject_should_not_copy_website_redirect_without_user_metadata":                CopyObject_should_not_copy_website_redirect_without_user_metadata,
		"CopyObject_should_replace_meta_props":                                             CopyObject_should_replace_meta_props,
		"CopyObject_overwrite_resets_attributes":                                           CopyObject_overwrite_resets_attributes,
		"CopyObject_invalid_website_redirect_location":                                     CopyObject_invalid_website_redirect_location,
		"CopyObject_default_content_type_with_replace_metadata":                            CopyObject_default_content_type_with_replace_metadata,
		"CopyObject_missing_bucket_lock":                                                   CopyObject_missing_bucket_lock,
		"CopyObject_invalid_legal_hold":                                                    CopyObject_invalid_legal_hold,
		"CopyObject_invalid_object_lock_mode":                                              CopyObject_invalid_object_lock_mode,
		"CopyObject_with_legal_hold":                                                       CopyObject_with_legal_hold,
		"CopyObject_with_retention_lock":                                                   CopyObject_with_retention_lock,
		"CopyObject_conditional_reads":                                                     CopyObject_conditional_reads,
		"CopyObject_conditional_reads_date_formats":                                        CopyObject_conditional_reads_date_formats,
		"CopyObject_conditional_writes":                                                    CopyObject_conditional_writes,
		"CopyObject_conditional_writes_precedence":                                         CopyObject_conditional_writes_precedence,
		"CopyObject_object_acl_not_supported":                                              CopyObject_object_acl_not_supported,
		"CopyObject_with_metadata":                                                         CopyObject_with_metadata,
		"CopyObject_invalid_checksum_algorithm":                                            CopyObject_invalid_checksum_algorithm,
		"CopyObject_create_checksum_on_copy":                                               CopyObject_create_checksum_on_copy,
		"CopyObject_should_copy_the_existing_checksum":                                     CopyObject_should_copy_the_existing_checksum,
		"CopyObject_should_replace_the_existing_checksum":                                  CopyObject_should_replace_the_existing_checksum,
		"CopyObject_to_itself_by_replacing_the_checksum":                                   CopyObject_to_itself_by_replacing_the_checksum,
		"CopyObject_with_special_characters":                                               CopyObject_with_special_characters,
		"CopyObject_success":                                                               CopyObject_success,
		"CopyObject_cross_bucket_server_side_copy":                                         CopyObject_cross_bucket_server_side_copy,
		"CopyObject_source_bucket_expected_owner":                                          CopyObject_source_bucket_expected_owner,
		"CopyObject_incorrect_source_bucket_expected_owner":                                CopyObject_incorrect_source_bucket_expected_owner,
		"CopyObject_non_empty_body":                                                        CopyObject_non_empty_body,
		"PutObjectTagging_non_existing_object":                                             PutObjectTagging_non_existing_object,
		"PutObjectTagging_long_tags":                                                       PutObjectTagging_long_tags,
		"PutObjectTagging_duplicate_keys":                                                  PutObjectTagging_duplicate_keys,
		"PutObjectTagging_tag_count_limit":                                                 PutObjectTagging_tag_count_limit,
		"PutObjectTagging_invalid_tags":                                                    PutObjectTagging_invalid_tags,
		"PutObjectTagging_invalid_tag_error_fields":                                        PutObjectTagging_invalid_tag_error_fields,
		"PutObjectTagging_success":                                                         PutObjectTagging_success,
		"PutObjectTagging_empty_version_id":                                                PutObjectTagging_empty_version_id,
		"PutObjectTagging_body_size_limit":                                                 PutObjectTagging_body_size_limit,
		"GetObjectTagging_non_existing_object":                                             GetObjectTagging_non_existing_object,
		"GetObjectTagging_unset_tags":                                                      GetObjectTagging_unset_tags,
		"GetObjectTagging_invalid_parent":                                                  GetObjectTagging_invalid_parent,
		"GetObjectTagging_success":                                                         GetObjectTagging_success,
		"GetObjectTagging_empty_version_id":                                                GetObjectTagging_empty_version_id,
		"DeleteObjectTagging_non_existing_object":                                          DeleteObjectTagging_non_existing_object,
		"DeleteObjectTagging_success_status":                                               DeleteObjectTagging_success_status,
		"DeleteObjectTagging_success":                                                      DeleteObjectTagging_success,
		"DeleteObjectTagging_empty_version_id":                                             DeleteObjectTagging_empty_version_id,
		"DeleteObjectTagging_expected_bucket_owner":                                        DeleteObjectTagging_expected_bucket_owner,
		"CreateMultipartUpload_non_existing_bucket":                                        CreateMultipartUpload_non_existing_bucket,
		"CreateMultipartUpload_long_metadata":                                              CreateMultipartUpload_long_metadata,
		"CreateMultipartUpload_with_metadata":                                              CreateMultipartUpload_with_metadata,
		"CreateMultipartUpload_invalid_website_redirect_location":                          CreateMultipartUpload_invalid_website_redirect_location,
		"CreateMultipartUpload_with_tagging":                                               CreateMultipartUpload_with_tagging,
		"CreateMultipartUpload_with_object_lock":                                           CreateMultipartUpload_with_object_lock,
		"CreateMultipartUpload_with_object_lock_not_enabled":                               CreateMultipartUpload_with_object_lock_not_enabled,
		"CreateMultipartUpload_with_object_lock_invalid_retention":                         CreateMultipartUpload_with_object_lock_invalid_retention,
		"CreateMultipartUpload_past_retain_until_date":                                     CreateMultipartUpload_past_retain_until_date,
		"CreateMultipartUpload_invalid_legal_hold":                                         CreateMultipartUpload_invalid_legal_hold,
		"CreateMultipartUpload_invalid_object_lock_mode":                                   CreateMultipartUpload_invalid_object_lock_mode,
		"CreateMultipartUpload_object_acl_not_supported":                                   CreateMultipartUpload_object_acl_not_supported,
		"CreateMultipartUpload_invalid_checksum_algorithm":                                 CreateMultipartUpload_invalid_checksum_algorithm,
		"CreateMultipartUpload_empty_checksum_algorithm_with_checksum_type":                CreateMultipartUpload_empty_checksum_algorithm_with_checksum_type,
		"CreateMultipartUpload_type_algo_mismatch":                                         CreateMultipartUpload_type_algo_mismatch,
		"CreateMultipartUpload_invalid_checksum_type":                                      CreateMultipartUpload_invalid_checksum_type,
		"CreateMultipartUpload_valid_algo_type":                                            CreateMultipartUpload_valid_algo_type,
		"CreateMultipartUpload_success":                                                    CreateMultipartUpload_success,
		"CreateMultipartUpload_non_empty_body":                                             CreateMultipartUpload_non_empty_body,
		"UploadPart_non_existing_bucket":                                                   UploadPart_non_existing_bucket,
		"UploadPart_invalid_part_number":                                                   UploadPart_invalid_part_number,
		"UploadPart_non_existing_key":                                                      UploadPart_non_existing_key,
		"UploadPart_non_existing_mp_upload":                                                UploadPart_non_existing_mp_upload,
		"UploadPart_upload_id_path_traversal":                                              UploadPart_upload_id_path_traversal,
		"UploadPart_malformed_upload_id":                                                   UploadPart_malformed_upload_id,
		"UploadPart_multiple_checksum_headers":                                             UploadPart_multiple_checksum_headers,
		"UploadPart_invalid_checksum_header":                                               UploadPart_invalid_checksum_header,
		"UploadPart_checksum_header_and_algo_mismatch":                                     UploadPart_checksum_header_and_algo_mismatch,
		"UploadPart_checksum_algorithm_mistmatch_on_initialization":                        UploadPart_checksum_algorithm_mistmatch_on_initialization,
		"UploadPart_checksum_algorithm_mistmatch_on_initialization_with_value":             UploadPart_checksum_algorithm_mistmatch_on_initialization_with_value,
		"UploadPart_incorrect_checksums":                                                   UploadPart_incorrect_checksums,
		"UploadPart_no_checksum_with_full_object_checksum_type":                            UploadPart_no_checksum_with_full_object_checksum_type,
		"UploadPart_no_checksum_with_composite_checksum_type":                              UploadPart_no_checksum_with_composite_checksum_type,
		"UploadPart_with_checksums_success":                                                UploadPart_with_checksums_success,
		"UploadPart_success":                                                               UploadPart_success,
		"UploadPart_multipart_form_data_body":                                              UploadPart_multipart_form_data_body,
		"UploadPart_etag_quoting_consistency":                                              UploadPart_etag_quoting_consistency,
		"UploadPart_object_lock_checksum_required":                                         UploadPart_object_lock_checksum_required,
		"UploadPart_default_retention_checksum_required":                                   UploadPart_default_retention_checksum_required,
		"UploadPart_data_integrity_etag":                                                   UploadPart_data_integrity_etag,
		"UploadPartCopy_non_existing_bucket":                                               UploadPartCopy_non_existing_bucket,
		"UploadPartCopy_incorrect_uploadId":                                                UploadPartCopy_incorrect_uploadId,
		"UploadPartCopy_upload_id_path_traversal":                                          UploadPartCopy_upload_id_path_traversal,
		"UploadPartCopy_malformed_upload_id":                                               UploadPartCopy_malformed_upload_id,
		"UploadPartCopy_incorrect_object_key":                                              UploadPartCopy_incorrect_object_key,
		"UploadPartCopy_invalid_part_number":                                               UploadPartCopy_invalid_part_number,
		"UploadPartCopy_invalid_copy_source":                                               UploadPartCopy_invalid_copy_source,
		"UploadPartCopy_copy_source_encoded_version_id_separator":                          UploadPartCopy_copy_source_encoded_version_id_separator,
		"UploadPartCopy_non_existing_source_bucket":                                        UploadPartCopy_non_existing_source_bucket,
		"UploadPartCopy_non_existing_source_object_key":                                    UploadPartCopy_non_existing_source_object_key,
		"UploadPartCopy_success":                                                           UploadPartCopy_success,
		"UploadPartCopy_ignores_range_header":                                              UploadPartCopy_ignores_range_header,
		"UploadPartCopy_by_range_invalid_ranges":                                           UploadPartCopy_by_range_invalid_ranges,
		"UploadPartCopy_exceeding_copy_source_range":                                       UploadPartCopy_exceeding_copy_source_range,
		"UploadPartCopy_greater_range_than_obj_size":                                       UploadPartCopy_greater_range_than_obj_size,
		"UploadPartCopy_by_range_success":                                                  UploadPartCopy_by_range_success,
		"UploadPartCopy_conditional_reads":                                                 UploadPartCopy_conditional_reads,
		"UploadPartCopy_source_bucket_expected_owner":                                      UploadPartCopy_source_bucket_expected_owner,
		"UploadPartCopy_conditional_reads_date_formats":                                    UploadPartCopy_conditional_reads_date_formats,
		"UploadPartCopy_incorrect_source_bucket_expected_owner":                            UploadPartCopy_incorrect_source_bucket_expected_owner,
		"UploadPartCopy_non_empty_body":                                                    UploadPartCopy_non_empty_body,
		"UploadPartCopy_should_copy_the_checksum":                                          UploadPartCopy_should_copy_the_checksum,
		"UploadPartCopy_range_checksum_all_algorithms":                                     UploadPartCopy_range_checksum_all_algorithms,
		"UploadPartCopy_ranges_crc64nvme_full_object_complete":                             UploadPartCopy_ranges_crc64nvme_full_object_complete,
		"UploadPartCopy_whole_composite_source_complete":                                   UploadPartCopy_whole_composite_source_complete,
		"UploadPartCopy_should_not_copy_the_checksum":                                      UploadPartCopy_should_not_copy_the_checksum,
		"UploadPartCopy_should_calculate_the_checksum":                                     UploadPartCopy_should_calculate_the_checksum,
		"UploadPartCopy_data_integrity_etag":                                               UploadPartCopy_data_integrity_etag,
		"ListParts_incorrect_uploadId":                                                     ListParts_incorrect_uploadId,
		"ListParts_upload_id_path_traversal":                                               ListParts_upload_id_path_traversal,
		"ListParts_malformed_upload_id":                                                    ListParts_malformed_upload_id,
		"ListParts_incorrect_object_key":                                                   ListParts_incorrect_object_key,
		"ListParts_invalid_max_parts":                                                      ListParts_invalid_max_parts,
		"ListParts_invalid_part_number_marker":                                             ListParts_invalid_part_number_marker,
		"ListParts_default_max_parts":                                                      ListParts_default_max_parts,
		"ListParts_zero_max_parts":                                                         ListParts_zero_max_parts,
		"ListParts_truncated":                                                              ListParts_truncated,
		"ListParts_with_checksums":                                                         ListParts_with_checksums,
		"ListParts_null_checksums":                                                         ListParts_null_checksums,
		"ListParts_success":                                                                ListParts_success,
		"GetPart_missing_upload_id":                                                        GetPart_missing_upload_id,
		"GetPart_missing_part_number":                                                      GetPart_missing_part_number,
		"GetPart_invalid_part_number":                                                      GetPart_invalid_part_number,
		"GetPart_part_number_formats":                                                      GetPart_part_number_formats,
		"GetPart_unsupported_headers":                                                      GetPart_unsupported_headers,
		"GetPart_unsupported_query_params":                                                 GetPart_unsupported_query_params,
		"GetPart_invalid_range":                                                            GetPart_invalid_range,
		"GetPart_invalid_checksum_mode":                                                    GetPart_invalid_checksum_mode,
		"GetPart_validation_order":                                                         GetPart_validation_order,
		"GetPart_non_existing_bucket":                                                      GetPart_non_existing_bucket,
		"GetPart_non_existing_upload":                                                      GetPart_non_existing_upload,
		"GetPart_incorrect_object_key":                                                     GetPart_incorrect_object_key,
		"GetPart_aborted_upload":                                                           GetPart_aborted_upload,
		"GetPart_non_existing_part":                                                        GetPart_non_existing_part,
		"GetPart_success":                                                                  GetPart_success,
		"GetPart_overwritten_part":                                                         GetPart_overwritten_part,
		"GetPart_empty_part":                                                               GetPart_empty_part,
		"GetPart_range":                                                                    GetPart_range,
		"GetPart_unsatisfiable_range":                                                      GetPart_unsatisfiable_range,
		"GetPart_checksum_mode":                                                            GetPart_checksum_mode,
		"GetPart_with_checksums":                                                           GetPart_with_checksums,
		"GetPart_presigned_url":                                                            GetPart_presigned_url,
		"GetPart_completed_success":                                                        GetPart_completed_success,
		"GetPart_completed_range":                                                          GetPart_completed_range,
		"GetPart_completed_non_consecutive_parts":                                          GetPart_completed_non_consecutive_parts,
		"GetPart_completed_replaced_object":                                                GetPart_completed_replaced_object,
		"GetPart_completed_copied_object":                                                  GetPart_completed_copied_object,
		"GetPart_completed_part_left_out":                                                  GetPart_completed_part_left_out,
		"GetPart_completed_with_upload_in_progress":                                        GetPart_completed_with_upload_in_progress,
		"GetPart_versioning_version_id":                                                    GetPart_versioning_version_id,
		"GetPart_versioning_null_version":                                                  GetPart_versioning_null_version,
		"GetPart_access_denied":                                                            GetPart_access_denied,
		"GetPart_non_existing_upload_access":                                               GetPart_non_existing_upload_access,
		"GetPart_policy_actions":                                                           GetPart_policy_actions,
		"GetPart_policy_explicit_deny":                                                     GetPart_policy_explicit_deny,
		"GetPart_policy_versioning_actions":                                                GetPart_policy_versioning_actions,
		"GetPart_acl_read_grant":                                                           GetPart_acl_read_grant,
		"GetPart_anonymous_access":                                                         GetPart_anonymous_access,
		"GetPart_data_integrity_etag":                                                      GetPart_data_integrity_etag,
		"GetPart_race_upload_part":                                                         GetPart_race_upload_part,
		"GetPart_race_complete":                                                            GetPart_race_complete,
		"ListMultipartUploads_non_existing_bucket":                                         ListMultipartUploads_non_existing_bucket,
		"ListMultipartUploads_empty_result":                                                ListMultipartUploads_empty_result,
		"ListMultipartUploads_invalid_max_uploads":                                         ListMultipartUploads_invalid_max_uploads,
		"ListMultipartUploads_max_uploads":                                                 ListMultipartUploads_max_uploads,
		"ListMultipartUploads_next_markers_not_truncated":                                  ListMultipartUploads_next_markers_not_truncated,
		"ListMultipartUploads_exceeding_max_uploads":                                       ListMultipartUploads_exceeding_max_uploads,
		"ListMultipartUploads_ignore_upload_id_marker":                                     ListMultipartUploads_ignore_upload_id_marker,
		"ListMultipartUploads_invalid_uploadId_marker":                                     ListMultipartUploads_invalid_uploadId_marker,
		"ListMultipartUploads_keyMarker_not_from_list":                                     ListMultipartUploads_keyMarker_not_from_list,
		"ListMultipartUploads_upload_id_marker_with_key_marker":                            ListMultipartUploads_upload_id_marker_with_key_marker,
		"ListMultipartUploads_delimiter_truncated":                                         ListMultipartUploads_delimiter_truncated,
		"ListMultipartUploads_upload_id_marker_truncated":                                  ListMultipartUploads_upload_id_marker_truncated,
		"ListMultipartUploads_url_encoding":                                                ListMultipartUploads_url_encoding,
		"ListMultipartUploads_prefix":                                                      ListMultipartUploads_prefix,
		"ListMultipartUploads_both_delimiter_and_prefix":                                   ListMultipartUploads_both_delimiter_and_prefix,
		"ListMultipartUploads_with_upload_id":                                              ListMultipartUploads_with_upload_id,
		"ListMultipartUploads_with_checksums":                                              ListMultipartUploads_with_checksums,
		"AbortMultipartUpload_non_existing_bucket":                                         AbortMultipartUpload_non_existing_bucket,
		"AbortMultipartUpload_incorrect_uploadId":                                          AbortMultipartUpload_incorrect_uploadId,
		"AbortMultipartUpload_upload_id_path_traversal":                                    AbortMultipartUpload_upload_id_path_traversal,
		"AbortMultipartUpload_incorrect_object_key":                                        AbortMultipartUpload_incorrect_object_key,
		"AbortMultipartUpload_success":                                                     AbortMultipartUpload_success,
		"AbortMultipartUpload_success_status_code":                                         AbortMultipartUpload_success_status_code,
		"AbortMultipartUpload_if_match_initiated_time":                                     AbortMultipartUpload_if_match_initiated_time,
		"AbortMultipartUpload_if_match_initiated_time_date_formats":                        AbortMultipartUpload_if_match_initiated_time_date_formats,
		"AbortMultipartUpload_if_match_initiated_time_invalid_date_first":                  AbortMultipartUpload_if_match_initiated_time_invalid_date_first,
		"CompletedMultipartUpload_non_existing_bucket":                                     CompletedMultipartUpload_non_existing_bucket,
		"CompleteMultipartUpload_upload_id_path_traversal":                                 CompleteMultipartUpload_upload_id_path_traversal,
		"CompleteMultipartUpload_malformed_upload_id":                                      CompleteMultipartUpload_malformed_upload_id,
		"CompleteMultipartUpload_invalid_part_number":                                      CompleteMultipartUpload_invalid_part_number,
		"CompleteMultipartUpload_default_content_type":                                     CompleteMultipartUpload_default_content_type,
		"CompleteMultipartUpload_overwrite_resets_attributes":                              CompleteMultipartUpload_overwrite_resets_attributes,
		"CompleteMultipartUpload_invalid_ETag":                                             CompleteMultipartUpload_invalid_ETag,
		"CompleteMultipartUpload_invalid_ETag_error_fields":                                CompleteMultipartUpload_invalid_ETag_error_fields,
		"CompleteMultipartUpload_small_upload_size":                                        CompleteMultipartUpload_small_upload_size,
		"CompleteMultipartUpload_empty_parts":                                              CompleteMultipartUpload_empty_parts,
		"CompleteMultipartUpload_missing_part_fields":                                      CompleteMultipartUpload_missing_part_fields,
		"CompleteMultipartUpload_incorrect_part_number":                                    CompleteMultipartUpload_incorrect_part_number,
		"CompleteMultipartUpload_incorrect_parts_order":                                    CompleteMultipartUpload_incorrect_parts_order,
		"CompleteMultipartUpload_mpu_object_size":                                          CompleteMultipartUpload_mpu_object_size,
		"CompleteMultipartUpload_conditional_writes":                                       CompleteMultipartUpload_conditional_writes,
		"CompleteMultipartUpload_with_metadata":                                            CompleteMultipartUpload_with_metadata,
		"CompleteMultipartUpload_invalid_checksum_type":                                    CompleteMultipartUpload_invalid_checksum_type,
		"CompleteMultipartUpload_invalid_checksum_part":                                    CompleteMultipartUpload_invalid_checksum_part,
		"CompleteMultipartUpload_multiple_checksum_part":                                   CompleteMultipartUpload_multiple_checksum_part,
		"CompleteMultipartUpload_incorrect_checksum_part":                                  CompleteMultipartUpload_incorrect_checksum_part,
		"CompleteMultipartUpload_different_checksum_part":                                  CompleteMultipartUpload_different_checksum_part,
		"CompleteMultipartUpload_missing_part_checksum":                                    CompleteMultipartUpload_missing_part_checksum,
		"CompleteMultipartUpload_multiple_final_checksums":                                 CompleteMultipartUpload_multiple_final_checksums,
		"CompleteMultipartUpload_invalid_final_checksums":                                  CompleteMultipartUpload_invalid_final_checksums,
		"CompleteMultipartUpload_incorrect_final_checksums":                                CompleteMultipartUpload_incorrect_final_checksums,
		"CompleteMultipartUpload_should_calculate_the_final_checksum_full_object":          CompleteMultipartUpload_should_calculate_the_final_checksum_full_object,
		"CompleteMultipartUpload_should_verify_the_final_checksum":                         CompleteMultipartUpload_should_verify_the_final_checksum,
		"CompleteMultipartUpload_should_verify_final_composite_checksum":                   CompleteMultipartUpload_should_verify_final_composite_checksum,
		"CompleteMultipartUpload_invalid_final_composite_checksum":                         CompleteMultipartUpload_invalid_final_composite_checksum,
		"CompleteMultipartUpload_checksum_type_mismatch":                                   CompleteMultipartUpload_checksum_type_mismatch,
		"CompleteMultipartUpload_should_ignore_the_final_checksum":                         CompleteMultipartUpload_should_ignore_the_final_checksum,
		"CompleteMultipartUpload_should_succeed_without_final_checksum_type":               CompleteMultipartUpload_should_succeed_without_final_checksum_type,
		"CompleteMultipartUpload_success":                                                  CompleteMultipartUpload_success,
		"CompleteMultipartUpload_data_integrity_etag":                                      CompleteMultipartUpload_data_integrity_etag,
		"CompleteMultipartUpload_already_completed":                                        CompleteMultipartUpload_already_completed,
		"CompleteMultipartUpload_upload_of_another_bucket":                                 CompleteMultipartUpload_upload_of_another_bucket,
		"CompleteMultipartUpload_upload_of_another_key":                                    CompleteMultipartUpload_upload_of_another_key,
		"CompleteMultipartUpload_non_existing_upload_existing_key":                         CompleteMultipartUpload_non_existing_upload_existing_key,
		"CompleteMultipartUpload_aborted_upload_existing_key":                              CompleteMultipartUpload_aborted_upload_existing_key,
		"CompleteMultipartUpload_already_completed_different_parts":                        CompleteMultipartUpload_already_completed_different_parts,
		"CompleteMultipartUpload_already_completed_overwritten":                            CompleteMultipartUpload_already_completed_overwritten,
		"CompleteMultipartUpload_racey_success":                                            CompleteMultipartUpload_racey_success,
		"CompleteMultipartUpload_racey_data_integrity":                                     CompleteMultipartUpload_racey_data_integrity,
		"CompleteMultipartUpload_body_size_limit":                                          CompleteMultipartUpload_body_size_limit,
		"PutBucketAcl_non_existing_bucket":                                                 PutBucketAcl_non_existing_bucket,
		"PutBucketAcl_disabled":                                                            PutBucketAcl_disabled,
		"PutBucketAcl_none_of_the_options_specified":                                       PutBucketAcl_none_of_the_options_specified,
		"PutBucketAcl_invalid_canned_acl":                                                  PutBucketAcl_invalid_canned_acl,
		"PutBucketAcl_invalid_acl_canned_and_acp":                                          PutBucketAcl_invalid_acl_canned_and_acp,
		"PutBucketAcl_invalid_acl_canned_and_grants":                                       PutBucketAcl_invalid_acl_canned_and_grants,
		"PutBucketAcl_invalid_acl_acp_and_grants":                                          PutBucketAcl_invalid_acl_acp_and_grants,
		"PutBucketAcl_invalid_owner":                                                       PutBucketAcl_invalid_owner,
		"PutBucketAcl_invalid_owner_not_in_body":                                           PutBucketAcl_invalid_owner_not_in_body,
		"PutBucketAcl_invalid_empty_owner_id_in_body":                                      PutBucketAcl_invalid_empty_owner_id_in_body,
		"PutBucketAcl_invalid_permission_in_body":                                          PutBucketAcl_invalid_permission_in_body,
		"PutBucketAcl_invalid_grantee_type_in_body":                                        PutBucketAcl_invalid_grantee_type_in_body,
		"PutBucketAcl_empty_grantee_ID_in_body":                                            PutBucketAcl_empty_grantee_ID_in_body,
		"PutBucketAcl_missing_grantee_in_body":                                             PutBucketAcl_missing_grantee_in_body,
		"PutBucketAcl_malformed_group_grantee_in_body":                                     PutBucketAcl_malformed_group_grantee_in_body,
		"PutBucketAcl_invalid_group_uri_in_body":                                           PutBucketAcl_invalid_group_uri_in_body,
		"PutBucketAcl_unsupported_group_in_body":                                           PutBucketAcl_unsupported_group_in_body,
		"PutBucketAcl_success_access_denied":                                               PutBucketAcl_success_access_denied,
		"PutBucketAcl_success_grants":                                                      PutBucketAcl_success_grants,
		"PutBucketAcl_success_canned_acl":                                                  PutBucketAcl_success_canned_acl,
		"PutBucketAcl_success_acp":                                                         PutBucketAcl_success_acp,
		"PutBucketAcl_success_grant_headers_round_trip":                                    PutBucketAcl_success_grant_headers_round_trip,
		"PutBucketAcl_success_group_grantee":                                               PutBucketAcl_success_group_grantee,
		"PutBucketAcl_success_canned_acl_round_trip":                                       PutBucketAcl_success_canned_acl_round_trip,
		"PutBucketAcl_success_all_users_full_control":                                      PutBucketAcl_success_all_users_full_control,
		"PutBucketAcl_body_size_limit":                                                     PutBucketAcl_body_size_limit,
		"GetBucketAcl_non_existing_bucket":                                                 GetBucketAcl_non_existing_bucket,
		"GetBucketAcl_translation_canned_public_read":                                      GetBucketAcl_translation_canned_public_read,
		"GetBucketAcl_translation_canned_public_read_write":                                GetBucketAcl_translation_canned_public_read_write,
		"GetBucketAcl_translation_canned_private":                                          GetBucketAcl_translation_canned_private,
		"GetBucketAcl_access_denied":                                                       GetBucketAcl_access_denied,
		"GetBucketAcl_success":                                                             GetBucketAcl_success,
		"PutBucketPolicy_non_existing_bucket":                                              PutBucketPolicy_non_existing_bucket,
		"PutBucketPolicy_invalid_json":                                                     PutBucketPolicy_invalid_json,
		"PutBucketPolicy_statement_not_provided":                                           PutBucketPolicy_statement_not_provided,
		"PutBucketPolicy_empty_statement":                                                  PutBucketPolicy_empty_statement,
		"PutBucketPolicy_invalid_effect":                                                   PutBucketPolicy_invalid_effect,
		"PutBucketPolicy_invalid_action":                                                   PutBucketPolicy_invalid_action,
		"PutBucketPolicy_empty_principals_string":                                          PutBucketPolicy_empty_principals_string,
		"PutBucketPolicy_empty_principals_array":                                           PutBucketPolicy_empty_principals_array,
		"PutBucketPolicy_principals_aws_struct_empty_string":                               PutBucketPolicy_principals_aws_struct_empty_string,
		"PutBucketPolicy_principals_aws_struct_empty_string_slice":                         PutBucketPolicy_principals_aws_struct_empty_string_slice,
		"PutBucketPolicy_principals_incorrect_wildcard_usage":                              PutBucketPolicy_principals_incorrect_wildcard_usage,
		"PutBucketPolicy_non_existing_principals":                                          PutBucketPolicy_non_existing_principals,
		"PutBucketPolicy_empty_resources_string":                                           PutBucketPolicy_empty_resources_string,
		"PutBucketPolicy_empty_resources_array":                                            PutBucketPolicy_empty_resources_array,
		"PutBucketPolicy_invalid_resource_prefix":                                          PutBucketPolicy_invalid_resource_prefix,
		"PutBucketPolicy_invalid_resource_with_starting_slash":                             PutBucketPolicy_invalid_resource_with_starting_slash,
		"PutBucketPolicy_duplicate_resource":                                               PutBucketPolicy_duplicate_resource,
		"PutBucketPolicy_incorrect_bucket_name":                                            PutBucketPolicy_incorrect_bucket_name,
		"PutBucketPolicy_action_resource_mismatch":                                         PutBucketPolicy_action_resource_mismatch,
		"PutBucketPolicy_explicit_deny":                                                    PutBucketPolicy_explicit_deny,
		"PutBucketPolicy_multi_wildcard_resource":                                          PutBucketPolicy_multi_wildcard_resource,
		"PutBucketPolicy_any_char_match":                                                   PutBucketPolicy_any_char_match,
		"PutBucketPolicy_normalized_size_limit":                                            PutBucketPolicy_normalized_size_limit,
		"PutBucketPolicy_body_size_limit":                                                  PutBucketPolicy_body_size_limit,
		"PutBucketPolicy_version":                                                          PutBucketPolicy_version,
		"PutBucketPolicy_success":                                                          PutBucketPolicy_success,
		"PutBucketPolicy_status":                                                           PutBucketPolicy_status,
		"PutBucketPolicy_condition_invalid_operator":                                       PutBucketPolicy_condition_invalid_operator,
		"PutBucketPolicy_condition_invalid_key":                                            PutBucketPolicy_condition_invalid_key,
		"PutBucketPolicy_condition_action_mismatch":                                        PutBucketPolicy_condition_action_mismatch,
		"PutBucketPolicy_condition_conditional_write_keys":                                 PutBucketPolicy_condition_conditional_write_keys,
		"PutBucketPolicy_condition_signature_keys":                                         PutBucketPolicy_condition_signature_keys,
		"PutBucketPolicy_condition_encryption_keys":                                        PutBucketPolicy_condition_encryption_keys,
		"PutBucketPolicy_condition_invalid_ip":                                             PutBucketPolicy_condition_invalid_ip,
		"GetBucketPolicy_non_existing_bucket":                                              GetBucketPolicy_non_existing_bucket,
		"GetBucketPolicy_not_set":                                                          GetBucketPolicy_not_set,
		"GetBucketPolicy_success":                                                          GetBucketPolicy_success,
		"GetBucketPolicyStatus_non_existing_bucket":                                        GetBucketPolicyStatus_non_existing_bucket,
		"GetBucketPolicyStatus_no_such_bucket_policy":                                      GetBucketPolicyStatus_no_such_bucket_policy,
		"GetBucketPolicyStatus_success":                                                    GetBucketPolicyStatus_success,
		"DeleteBucketPolicy_non_existing_bucket":                                           DeleteBucketPolicy_non_existing_bucket,
		"DeleteBucketPolicy_remove_before_setting":                                         DeleteBucketPolicy_remove_before_setting,
		"DeleteBucketPolicy_success":                                                       DeleteBucketPolicy_success,
		"PutBucketCors_non_existing_bucket":                                                PutBucketCors_non_existing_bucket,
		"PutBucketCors_empty_cors_rules":                                                   PutBucketCors_empty_cors_rules,
		"PutBucketCors_invalid_allowed_origins":                                            PutBucketCors_invalid_allowed_origins,
		"PutBucketCors_invalid_method":                                                     PutBucketCors_invalid_method,
		"PutBucketCors_invalid_header":                                                     PutBucketCors_invalid_header,
		"PutBucketCors_multiple_wildcard_allowed_header":                                   PutBucketCors_multiple_wildcard_allowed_header,
		"PutBucketCors_wildcard_expose_header":                                             PutBucketCors_wildcard_expose_header,
		"PutBucketCors_rules_limit":                                                        PutBucketCors_rules_limit,
		"PutBucketCors_md5":                                                                PutBucketCors_md5,
		"GetBucketCors_non_existing_bucket":                                                GetBucketCors_non_existing_bucket,
		"GetBucketCors_no_such_bucket_cors":                                                GetBucketCors_no_such_bucket_cors,
		"GetBucketCors_success":                                                            GetBucketCors_success,
		"DeleteBucketCors_non_existing_bucket":                                             DeleteBucketCors_non_existing_bucket,
		"DeleteBucketCors_success":                                                         DeleteBucketCors_success,
		"PutBucketCors_success":                                                            PutBucketCors_success,
		"PutBucketCors_body_size_limit":                                                    PutBucketCors_body_size_limit,
		"PutBucketWebsite_non_existing_bucket":                                             PutBucketWebsite_non_existing_bucket,
		"PutBucketWebsite_empty_suffix":                                                    PutBucketWebsite_empty_suffix,
		"PutBucketWebsite_empty_configuration":                                             PutBucketWebsite_empty_configuration,
		"PutBucketWebsite_suffix_with_slash":                                               PutBucketWebsite_suffix_with_slash,
		"PutBucketWebsite_invalid_redirect_protocol":                                       PutBucketWebsite_invalid_redirect_protocol,
		"PutBucketWebsite_redirectAll_index_error_routingRules":                            PutBucketWebsite_redirectAll_index_error_routingRules,
		"PutBucketWebsite_invalid_routing_rule_protocol":                                   PutBucketWebsite_invalid_routing_rule_protocol,
		"PutBucketWebsite_empty_routing_rule_condition":                                    PutBucketWebsite_empty_routing_rule_condition,
		"PutBucketWebsite_empty_routing_rule_redirect":                                     PutBucketWebsite_empty_routing_rule_redirect,
		"PutBucketWebsite_empty_error_document_key":                                        PutBucketWebsite_empty_error_document_key,
		"PutBucketWebsite_too_many_routing_rules":                                          PutBucketWebsite_too_many_routing_rules,
		"PutBucketWebsite_routing_rule_replace_key_and_prefix":                             PutBucketWebsite_routing_rule_replace_key_and_prefix,
		"PutBucketWebsite_invalid_http_redirect_code":                                      PutBucketWebsite_invalid_http_redirect_code,
		"PutBucketWebsite_invalid_http_error_code":                                         PutBucketWebsite_invalid_http_error_code,
		"PutBucketWebsite_request_too_large":                                               PutBucketWebsite_request_too_large,
		"PutBucketWebsite_success":                                                         PutBucketWebsite_success,
		"PutBucketWebsite_success_redirect_all":                                            PutBucketWebsite_success_redirect_all,
		"PutBucketWebsite_body_size_limit":                                                 PutBucketWebsite_body_size_limit,
		"GetBucketWebsite_non_existing_bucket":                                             GetBucketWebsite_non_existing_bucket,
		"GetBucketWebsite_no_such_website_config":                                          GetBucketWebsite_no_such_website_config,
		"GetBucketWebsite_success":                                                         GetBucketWebsite_success,
		"GetBucketWebsite_success_redirect_all":                                            GetBucketWebsite_success_redirect_all,
		"DeleteBucketWebsite_non_existing_bucket":                                          DeleteBucketWebsite_non_existing_bucket,
		"DeleteBucketWebsite_success":                                                      DeleteBucketWebsite_success,
		"WebsiteHosting_error_document_served":                                             WebsiteHosting_error_document_served,
		"WebsiteHosting_error_document_not_found":                                          WebsiteHosting_error_document_not_found,
		"WebsiteHosting_no_error_document":                                                 WebsiteHosting_no_error_document,
		"WebsiteHosting_no_bucket_in_request_location":                                     WebsiteHosting_no_bucket_in_request_location,
		"WebsiteHosting_private_object_and_error_document":                                 WebsiteHosting_private_object_and_error_document,
		"WebsiteHosting_routing_rule_post_request_redirect":                                WebsiteHosting_routing_rule_post_request_redirect,
		"WebsiteHosting_routing_rule_pre_request_redirect":                                 WebsiteHosting_routing_rule_pre_request_redirect,
		"WebsiteHosting_routing_rule_prefix_and_error_redirect":                            WebsiteHosting_routing_rule_prefix_and_error_redirect,
		"WebsiteHosting_routing_rule_no_match_serves_error_document":                       WebsiteHosting_routing_rule_no_match_serves_error_document,
		"WebsiteHosting_redirect_all_requests":                                             WebsiteHosting_redirect_all_requests,
		"WebsiteHosting_object_redirect_location":                                          WebsiteHosting_object_redirect_location,
		"WebsiteHosting_index_document":                                                    WebsiteHosting_index_document,
		"WebsiteHosting_index_error_document_and_routing_rules":                            WebsiteHosting_index_error_document_and_routing_rules,
		"WebsiteHosting_get_cors_headers":                                                  WebsiteHosting_get_cors_headers,
		"WebsiteHosting_head_cors_headers":                                                 WebsiteHosting_head_cors_headers,
		"WebsiteHosting_options_preflight_access_granted":                                  WebsiteHosting_options_preflight_access_granted,
		"WebsiteHosting_options_preflight_access_forbidden":                                WebsiteHosting_options_preflight_access_forbidden,
		"WebsiteHosting_options_preflight_missing_origin":                                  WebsiteHosting_options_preflight_missing_origin,
		"WebsiteHosting_url_encoded_object_key":                                            WebsiteHosting_url_encoded_object_key,
		"PreflightOPTIONS_non_existing_bucket":                                             PreflightOPTIONS_non_existing_bucket,
		"PreflightOPTIONS_missing_origin":                                                  PreflightOPTIONS_missing_origin,
		"PreflightOPTIONS_invalid_request_method":                                          PreflightOPTIONS_invalid_request_method,
		"PreflightOPTIONS_invalid_request_headers":                                         PreflightOPTIONS_invalid_request_headers,
		"PreflightOPTIONS_unset_bucket_cors":                                               PreflightOPTIONS_unset_bucket_cors,
		"PreflightOPTIONS_access_forbidden":                                                PreflightOPTIONS_access_forbidden,
		"PreflightOPTIONS_access_granted":                                                  PreflightOPTIONS_access_granted,
		"CORSMiddleware_invalid_method":                                                    CORSMiddleware_invalid_method,
		"CORSMiddleware_invalid_headers":                                                   CORSMiddleware_invalid_headers,
		"CORSMiddleware_access_forbidden":                                                  CORSMiddleware_access_forbidden,
		"CORSMiddleware_access_granted":                                                    CORSMiddleware_access_granted,
		"PutObjectLockConfiguration_non_existing_bucket":                                   PutObjectLockConfiguration_non_existing_bucket,
		"PutObjectLockConfiguration_empty_request_body":                                    PutObjectLockConfiguration_empty_request_body,
		"PutObjectLockConfiguration_malformed_body":                                        PutObjectLockConfiguration_malformed_body,
		"PutObjectLockConfiguration_not_enabled_on_bucket_creation":                        PutObjectLockConfiguration_not_enabled_on_bucket_creation,
		"PutObjectLockConfiguration_invalid_status":                                        PutObjectLockConfiguration_invalid_status,
		"PutObjectLockConfiguration_invalid_mode":                                          PutObjectLockConfiguration_invalid_mode,
		"PutObjectLockConfiguration_both_years_and_days":                                   PutObjectLockConfiguration_both_years_and_days,
		"PutObjectLockConfiguration_invalid_years_days":                                    PutObjectLockConfiguration_invalid_years_days,
		"PutObjectLockConfiguration_default_retention_missing_period":                      PutObjectLockConfiguration_default_retention_missing_period,
		"PutObjectLockConfiguration_rule_without_default_retention":                        PutObjectLockConfiguration_rule_without_default_retention,
		"PutObjectLockConfiguration_success":                                               PutObjectLockConfiguration_success,
		"PutObjectLockConfiguration_body_size_limit":                                       PutObjectLockConfiguration_body_size_limit,
		"GetObjectLockConfiguration_non_existing_bucket":                                   GetObjectLockConfiguration_non_existing_bucket,
		"GetObjectLockConfiguration_unset_config":                                          GetObjectLockConfiguration_unset_config,
		"GetObjectLockConfiguration_no_default_retention":                                  GetObjectLockConfiguration_no_default_retention,
		"GetObjectLockConfiguration_success":                                               GetObjectLockConfiguration_success,
		"PutObjectRetention_non_existing_bucket":                                           PutObjectRetention_non_existing_bucket,
		"PutObjectRetention_non_existing_object":                                           PutObjectRetention_non_existing_object,
		"PutObjectRetention_unset_bucket_object_lock_config":                               PutObjectRetention_unset_bucket_object_lock_config,
		"PutObjectRetention_expired_retain_until_date":                                     PutObjectRetention_expired_retain_until_date,
		"PutObjectRetention_invalid_mode":                                                  PutObjectRetention_invalid_mode,
		"PutObjectRetention_overwrite_compliance_mode":                                     PutObjectRetention_overwrite_compliance_mode,
		"PutObjectRetention_overwrite_compliance_with_compliance":                          PutObjectRetention_overwrite_compliance_with_compliance,
		"PutObjectRetention_overwrite_governance_with_governance":                          PutObjectRetention_overwrite_governance_with_governance,
		"PutObjectRetention_overwrite_governance_without_bypass_specified":                 PutObjectRetention_overwrite_governance_without_bypass_specified,
		"PutObjectRetention_overwrite_governance_with_permission":                          PutObjectRetention_overwrite_governance_with_permission,
		"PutObjectRetention_shorten_governance_without_bypass":                             PutObjectRetention_shorten_governance_without_bypass,
		"PutObjectRetention_shorten_governance_with_bypass":                                PutObjectRetention_shorten_governance_with_bypass,
		"PutObjectRetention_shorten_compliance_denied":                                     PutObjectRetention_shorten_compliance_denied,
		"PutObjectRetention_rewrite_same_date":                                             PutObjectRetention_rewrite_same_date,
		"PutObjectRetention_success":                                                       PutObjectRetention_success,
		"PutObjectRetention_empty_version_id":                                              PutObjectRetention_empty_version_id,
		"PutObjectRetention_body_size_limit":                                               PutObjectRetention_body_size_limit,
		"GetObjectRetention_non_existing_bucket":                                           GetObjectRetention_non_existing_bucket,
		"GetObjectRetention_non_existing_object":                                           GetObjectRetention_non_existing_object,
		"GetObjectRetention_disabled_lock":                                                 GetObjectRetention_disabled_lock,
		"GetObjectRetention_unset_config":                                                  GetObjectRetention_unset_config,
		"GetObjectRetention_success":                                                       GetObjectRetention_success,
		"GetObjectRetention_retain_until_date_format":                                      GetObjectRetention_retain_until_date_format,
		"GetObjectRetention_empty_version_id":                                              GetObjectRetention_empty_version_id,
		"PutObjectLegalHold_non_existing_bucket":                                           PutObjectLegalHold_non_existing_bucket,
		"PutObjectLegalHold_non_existing_object":                                           PutObjectLegalHold_non_existing_object,
		"PutObjectLegalHold_invalid_body":                                                  PutObjectLegalHold_invalid_body,
		"PutObjectLegalHold_invalid_status":                                                PutObjectLegalHold_invalid_status,
		"PutObjectLegalHold_unset_bucket_object_lock_config":                               PutObjectLegalHold_unset_bucket_object_lock_config,
		"PutObjectLegalHold_success":                                                       PutObjectLegalHold_success,
		"PutObjectLegalHold_empty_version_id":                                              PutObjectLegalHold_empty_version_id,
		"PutObjectLegalHold_body_size_limit":                                               PutObjectLegalHold_body_size_limit,
		"GetObjectLegalHold_non_existing_bucket":                                           GetObjectLegalHold_non_existing_bucket,
		"GetObjectLegalHold_non_existing_object":                                           GetObjectLegalHold_non_existing_object,
		"GetObjectLegalHold_disabled_lock":                                                 GetObjectLegalHold_disabled_lock,
		"GetObjectLegalHold_unset_config":                                                  GetObjectLegalHold_unset_config,
		"GetObjectLegalHold_success":                                                       GetObjectLegalHold_success,
		"GetObjectLegalHold_empty_version_id":                                              GetObjectLegalHold_empty_version_id,
		"PutBucketAnalyticsConfiguration_not_implemented":                                  PutBucketAnalyticsConfiguration_not_implemented,
		"GetBucketAnalyticsConfiguration_not_implemented":                                  GetBucketAnalyticsConfiguration_not_implemented,
		"ListBucketAnalyticsConfiguration_not_implemented":                                 ListBucketAnalyticsConfiguration_not_implemented,
		"DeleteBucketAnalyticsConfiguration_not_implemented":                               DeleteBucketAnalyticsConfiguration_not_implemented,
		"PutBucketEncryption_non_existing_bucket":                                          PutBucketEncryption_non_existing_bucket,
		"PutBucketEncryption_empty_body":                                                   PutBucketEncryption_empty_body,
		"PutBucketEncryption_malformed_body":                                               PutBucketEncryption_malformed_body,
		"PutBucketEncryption_invalid_algorithm":                                            PutBucketEncryption_invalid_algorithm,
		"PutBucketEncryption_invalid_kms_key_id":                                           PutBucketEncryption_invalid_kms_key_id,
		"PutBucketEncryption_invalid_blocked_encryption_types":                             PutBucketEncryption_invalid_blocked_encryption_types,
		"PutBucketEncryption_fills_in_defaults":                                            PutBucketEncryption_fills_in_defaults,
		"PutBucketEncryption_success":                                                      PutBucketEncryption_success,
		"PutBucketEncryption_access_control":                                               PutBucketEncryption_access_control,
		"PutBucketEncryption_anonymous":                                                    PutBucketEncryption_anonymous,
		"PutBucketEncryption_body_size_limit":                                              PutBucketEncryption_body_size_limit,
		"GetBucketEncryption_non_existing_bucket":                                          GetBucketEncryption_non_existing_bucket,
		"GetBucketEncryption_default_configuration":                                        GetBucketEncryption_default_configuration,
		"GetBucketEncryption_access_control":                                               GetBucketEncryption_access_control,
		"DeleteBucketEncryption_non_existing_bucket":                                       DeleteBucketEncryption_non_existing_bucket,
		"DeleteBucketEncryption_unset_configuration":                                       DeleteBucketEncryption_unset_configuration,
		"DeleteBucketEncryption_resets_to_default":                                         DeleteBucketEncryption_resets_to_default,
		"PresignedAuth_Put_GetObject_sse":                                                  PresignedAuth_Put_GetObject_sse,
		"PutObject_sse_checksums":                                                          PutObject_sse_checksums,
		"GetObjectAttributes_sse_unsupported_headers":                                      GetObjectAttributes_sse_unsupported_headers,
		"CopyObject_unsupported_sse_not_implemented":                                       CopyObject_unsupported_sse_not_implemented,
		"CreateMultipartUpload_unsupported_sse_not_implemented":                            CreateMultipartUpload_unsupported_sse_not_implemented,
		"PostObject_unsupported_sse_not_implemented":                                       PostObject_unsupported_sse_not_implemented,
		"UploadPartCopy_sse_c_blocked":                                                     UploadPartCopy_sse_c_blocked,
		"ListParts_sse_unsupported_headers":                                                ListParts_sse_unsupported_headers,
		"ListParts_sse_c_invalid_headers":                                                  ListParts_sse_c_invalid_headers,
		"CompleteMultipartUpload_sse_checksums":                                            CompleteMultipartUpload_sse_checksums,
		"CompleteMultipartUpload_sse_small_part":                                           CompleteMultipartUpload_sse_small_part,
		"GetObject_sse_c_requires_tls":                                                     GetObject_sse_c_requires_tls,
		"Versioning_GetObject_sse_versions":                                                Versioning_GetObject_sse_versions,
		"Versioning_CopyObject_sse_from_version":                                           Versioning_CopyObject_sse_from_version,
		"PostObject_sse_c_blocked":                                                         PostObject_sse_c_blocked,
		"DeleteBucketEncryption_access_control":                                            DeleteBucketEncryption_access_control,
		"PutObject_sse_invalid_headers":                                                    PutObject_sse_invalid_headers,
		"PutObject_sse":                                                                    PutObject_sse,
		"PutObject_sse_bucket_default":                                                     PutObject_sse_bucket_default,
		"PutObject_sse_kms_context":                                                        PutObject_sse_kms_context,
		"PutObject_sse_kms_bucket_default":                                                 PutObject_sse_kms_bucket_default,
		"HeadObject_sse_unsupported_headers":                                               HeadObject_sse_unsupported_headers,
		"GetObjectAttributes_sse":                                                          GetObjectAttributes_sse,
		"GetObject_sse_unsupported_headers":                                                GetObject_sse_unsupported_headers,
		"ListObjects_sse":                                                                  ListObjects_sse,
		"ListObjectsV2_sse":                                                                ListObjectsV2_sse,
		"PutObject_sse_c_blocked":                                                          PutObject_sse_c_blocked,
		"HeadObject_sse_c_invalid_keys":                                                    HeadObject_sse_c_invalid_keys,
		"GetObjectAttributes_sse_c_invalid_keys":                                           GetObjectAttributes_sse_c_invalid_keys,
		"GetObject_sse_c_invalid_keys":                                                     GetObject_sse_c_invalid_keys,
		"GetObject_sse_c_conditions":                                                       GetObject_sse_c_conditions,
		"CopyObject_sse_c_invalid_source_keys":                                             CopyObject_sse_c_invalid_source_keys,
		"CopyObject_sse_c_key_rotation":                                                    CopyObject_sse_c_key_rotation,
		"CopyObject_sse_c_blocked":                                                         CopyObject_sse_c_blocked,
		"CreateMultipartUpload_sse_c_blocked":                                              CreateMultipartUpload_sse_c_blocked,
		"UploadPart_sse_c_invalid_keys":                                                    UploadPart_sse_c_invalid_keys,
		"UploadPart_sse_c_blocked":                                                         UploadPart_sse_c_blocked,
		"UploadPartCopy_sse_c_invalid_keys":                                                UploadPartCopy_sse_c_invalid_keys,
		"ListParts_sse_c_checksum_key":                                                     ListParts_sse_c_checksum_key,
		"GetPart_sse_c_not_supported":                                                      GetPart_sse_c_not_supported,
		"CompleteMultipartUpload_sse_c_keys":                                               CompleteMultipartUpload_sse_c_keys,
		"DeleteObject_sse_conditional_size":                                                DeleteObject_sse_conditional_size,
		"CopyObject_sse_invalid_headers":                                                   CopyObject_sse_invalid_headers,
		"CopyObject_sse":                                                                   CopyObject_sse,
		"CopyObject_sse_unchanged_copy_to_itself":                                          CopyObject_sse_unchanged_copy_to_itself,
		"CopyObject_sse_kms_context":                                                       CopyObject_sse_kms_context,
		"CopyObject_sse_kms_bucket_default":                                                CopyObject_sse_kms_bucket_default,
		"CreateMultipartUpload_sse_invalid_headers":                                        CreateMultipartUpload_sse_invalid_headers,
		"CreateMultipartUpload_sse":                                                        CreateMultipartUpload_sse,
		"CreateMultipartUpload_sse_kms_context":                                            CreateMultipartUpload_sse_kms_context,
		"CreateMultipartUpload_sse_kms_bucket_default":                                     CreateMultipartUpload_sse_kms_bucket_default,
		"UploadPart_sse_unsupported_headers":                                               UploadPart_sse_unsupported_headers,
		"UploadPart_sse":                                                                   UploadPart_sse,
		"UploadPartCopy_sse_unsupported_headers":                                           UploadPartCopy_sse_unsupported_headers,
		"UploadPartCopy_sse":                                                               UploadPartCopy_sse,
		"ListParts_sse":                                                                    ListParts_sse,
		"GetPart_sse_unsupported_headers":                                                  GetPart_sse_unsupported_headers,
		"GetPart_sse":                                                                      GetPart_sse,
		"CompleteMultipartUpload_sse_unsupported_headers":                                  CompleteMultipartUpload_sse_unsupported_headers,
		"CompleteMultipartUpload_sse":                                                      CompleteMultipartUpload_sse,
		"PostObject_sse_invalid_fields":                                                    PostObject_sse_invalid_fields,
		"PostObject_sse":                                                                   PostObject_sse,
		"PutObject_sse_policy_conditions":                                                  PutObject_sse_policy_conditions,
		"PutObject_sse_policy_condition_allow":                                             PutObject_sse_policy_condition_allow,
		"CopyObject_sse_policy_conditions":                                                 CopyObject_sse_policy_conditions,
		"CreateMultipartUpload_sse_policy_conditions":                                      CreateMultipartUpload_sse_policy_conditions,
		"UploadPart_sse_policy_conditions":                                                 UploadPart_sse_policy_conditions,
		"UploadPartCopy_sse_policy_conditions":                                             UploadPartCopy_sse_policy_conditions,
		"CompleteMultipartUpload_sse_policy_conditions":                                    CompleteMultipartUpload_sse_policy_conditions,
		"PostObject_sse_policy_conditions":                                                 PostObject_sse_policy_conditions,
		"PublicBucket_sse_kms":                                                             PublicBucket_sse_kms,
		"PublicBucket_sse_policy_conditions":                                               PublicBucket_sse_policy_conditions,
		"PostObject_sse_kms_context":                                                       PostObject_sse_kms_context,
		"PostObject_sse_kms_bucket_default":                                                PostObject_sse_kms_bucket_default,
		"ListObjectVersions_sse":                                                           ListObjectVersions_sse,
		"PutBucketEncryption_not_implemented":                                              PutBucketEncryption_not_implemented,
		"GetBucketEncryption_not_implemented":                                              GetBucketEncryption_not_implemented,
		"DeleteBucketEncryption_not_implemented":                                           DeleteBucketEncryption_not_implemented,
		"PutBucketIntelligentTieringConfiguration_not_implemented":                         PutBucketIntelligentTieringConfiguration_not_implemented,
		"GetBucketIntelligentTieringConfiguration_not_implemented":                         GetBucketIntelligentTieringConfiguration_not_implemented,
		"ListBucketIntelligentTieringConfiguration_not_implemented":                        ListBucketIntelligentTieringConfiguration_not_implemented,
		"DeleteBucketIntelligentTieringConfiguration_not_implemented":                      DeleteBucketIntelligentTieringConfiguration_not_implemented,
		"PutBucketInventoryConfiguration_not_implemented":                                  PutBucketInventoryConfiguration_not_implemented,
		"GetBucketInventoryConfiguration_not_implemented":                                  GetBucketInventoryConfiguration_not_implemented,
		"ListBucketInventoryConfiguration_not_implemented":                                 ListBucketInventoryConfiguration_not_implemented,
		"DeleteBucketInventoryConfiguration_not_implemented":                               DeleteBucketInventoryConfiguration_not_implemented,
		"PutBucketLifecycleConfiguration_not_implemented":                                  PutBucketLifecycleConfiguration_not_implemented,
		"GetBucketLifecycleConfiguration_not_implemented":                                  GetBucketLifecycleConfiguration_not_implemented,
		"DeleteBucketLifecycle_not_implemented":                                            DeleteBucketLifecycle_not_implemented,
		"PutBucketLogging_not_implemented":                                                 PutBucketLogging_not_implemented,
		"GetBucketLogging_not_implemented":                                                 GetBucketLogging_not_implemented,
		"PutBucketRequestPayment_not_implemented":                                          PutBucketRequestPayment_not_implemented,
		"GetBucketRequestPayment_not_implemented":                                          GetBucketRequestPayment_not_implemented,
		"PutBucketMetricsConfiguration_not_implemented":                                    PutBucketMetricsConfiguration_not_implemented,
		"GetBucketMetricsConfiguration_not_implemented":                                    GetBucketMetricsConfiguration_not_implemented,
		"ListBucketMetricsConfigurations_not_implemented":                                  ListBucketMetricsConfigurations_not_implemented,
		"DeleteBucketMetricsConfiguration_not_implemented":                                 DeleteBucketMetricsConfiguration_not_implemented,
		"PutBucketReplication_not_implemented":                                             PutBucketReplication_not_implemented,
		"GetBucketReplication_not_implemented":                                             GetBucketReplication_not_implemented,
		"DeleteBucketReplication_not_implemented":                                          DeleteBucketReplication_not_implemented,
		"PutPublicAccessBlock_not_implemented":                                             PutPublicAccessBlock_not_implemented,
		"GetPublicAccessBlock_not_implemented":                                             GetPublicAccessBlock_not_implemented,
		"DeletePublicAccessBlock_not_implemented":                                          DeletePublicAccessBlock_not_implemented,
		"PutBucketNotificationConfiguratio_not_implemented":                                PutBucketNotificationConfiguratio_not_implemented,
		"GetBucketNotificationConfiguratio_not_implemented":                                GetBucketNotificationConfiguratio_not_implemented,
		"PutBucketAccelerateConfiguration_not_implemented":                                 PutBucketAccelerateConfiguration_not_implemented,
		"GetBucketAccelerateConfiguration_not_implemented":                                 GetBucketAccelerateConfiguration_not_implemented,
		"PutObjectAcl_not_implemented":                                                     PutObjectAcl_not_implemented,
		"GetObjectAcl_not_implemented":                                                     GetObjectAcl_not_implemented,
		"WORMProtection_bucket_object_lock_configuration_governance_mode":                  WORMProtection_bucket_object_lock_configuration_governance_mode,
		"WORMProtection_bucket_object_lock_governance_bypass_delete":                       WORMProtection_bucket_object_lock_governance_bypass_delete,
		"WORMProtection_bucket_object_lock_governance_bypass_delete_multiple":              WORMProtection_bucket_object_lock_governance_bypass_delete_multiple,
		"WORMProtection_delete_objects_locked_object_partial_success":                      WORMProtection_delete_objects_locked_object_partial_success,
		"WORMProtection_object_lock_retention_compliance_locked":                           WORMProtection_object_lock_retention_compliance_locked,
		"WORMProtection_object_lock_retention_governance_locked":                           WORMProtection_object_lock_retention_governance_locked,
		"WORMProtection_object_lock_retention_governance_bypass_overwrite_put":             WORMProtection_object_lock_retention_governance_bypass_overwrite_put,
		"WORMProtection_object_lock_retention_governance_bypass_overwrite_copy":            WORMProtection_object_lock_retention_governance_bypass_overwrite_copy,
		"WORMProtection_object_lock_retention_governance_bypass_overwrite_mp":              WORMProtection_object_lock_retention_governance_bypass_overwrite_mp,
		"WORMProtection_object_lock_retention_governance_bypass_overwrite_post":            WORMProtection_object_lock_retention_governance_bypass_overwrite_post,
		"WORMProtection_unable_to_overwrite_locked_object_put":                             WORMProtection_unable_to_overwrite_locked_object_put,
		"WORMProtection_unable_to_overwrite_locked_object_copy":                            WORMProtection_unable_to_overwrite_locked_object_copy,
		"WORMProtection_unable_to_overwrite_locked_object_mp":                              WORMProtection_unable_to_overwrite_locked_object_mp,
		"WORMProtection_unable_to_overwrite_locked_object_post":                            WORMProtection_unable_to_overwrite_locked_object_post,
		"WORMProtection_object_lock_retention_governance_bypass_delete":                    WORMProtection_object_lock_retention_governance_bypass_delete,
		"WORMProtection_object_lock_retention_governance_bypass_delete_mul":                WORMProtection_object_lock_retention_governance_bypass_delete_mul,
		"WORMProtection_object_lock_legal_hold_locked":                                     WORMProtection_object_lock_legal_hold_locked,
		"WORMProtection_root_bypass_governance_retention_delete_object":                    WORMProtection_root_bypass_governance_retention_delete_object,
		"WORMProtection_default_retention_applies_to_new_objects":                          WORMProtection_default_retention_applies_to_new_objects,
		"WORMProtection_default_retention_survives_rule_change":                            WORMProtection_default_retention_survives_rule_change,
		"WORMProtection_default_retention_explicit_lock_settings":                          WORMProtection_default_retention_explicit_lock_settings,
		"WORMProtection_default_retention_set_at_create_multipart_upload":                  WORMProtection_default_retention_set_at_create_multipart_upload,
		"WORMProtection_legal_hold_outlives_expired_retention":                             WORMProtection_legal_hold_outlives_expired_retention,
		"PutObject_overwrite_dir_obj":                                                      PutObject_overwrite_dir_obj,
		"PutObject_overwrite_file_obj":                                                     PutObject_overwrite_file_obj,
		"PutObject_overwrite_file_obj_with_nested_obj":                                     PutObject_overwrite_file_obj_with_nested_obj,
		"PutObject_dir_obj_with_data":                                                      PutObject_dir_obj_with_data,
		"PutObject_windows_reserved_names":                                                 PutObject_windows_reserved_names,
		"PutObject_race_with_delete":                                                       PutObject_race_with_delete,
		"PutObject_race_with_sibling_deletes":                                              PutObject_race_with_sibling_deletes,
		"PutObject_race_into_new_dirs":                                                     PutObject_race_into_new_dirs,
		"CopyObject_race_with_sibling_deletes":                                             CopyObject_race_with_sibling_deletes,
		"CompleteMultipartUpload_race_with_sibling_deletes":                                CompleteMultipartUpload_race_with_sibling_deletes,
		"ListObjects_race_with_parent_dir_replaced":                                        ListObjects_race_with_parent_dir_replaced,
		"PutObject_race_with_parent_object_deletes":                                        PutObject_race_with_parent_object_deletes,
		"PutObject_race_with_sibling_version_deletes":                                      PutObject_race_with_sibling_version_deletes,
		"DeleteObject_race_with_version_deletes":                                           DeleteObject_race_with_version_deletes,
		"ListObjects_race_with_prefix_removal":                                             ListObjects_race_with_prefix_removal,
		"HeadObject_GetObject_race_with_delete":                                            HeadObject_GetObject_race_with_delete,
		"GetObject_etag_race_with_put":                                                     GetObject_etag_race_with_put,
		"ListObjectsV2_race_with_overwrite":                                                ListObjectsV2_race_with_overwrite,
		"PutObject_race_with_delete_same_key":                                              PutObject_race_with_delete_same_key,
		"DeleteObject_race_with_delete":                                                    DeleteObject_race_with_delete,
		"PutObject_reserved_key":                                                           PutObject_reserved_key,
		"CreateMultipartUpload_reserved_key":                                               CreateMultipartUpload_reserved_key,
		"GetObject_reserved_key":                                                           GetObject_reserved_key,
		"CopyObject_reserved_key":                                                          CopyObject_reserved_key,
		"DeleteObject_reserved_key":                                                        DeleteObject_reserved_key,
		"ListObjectsV2_reserved_prefix":                                                    ListObjectsV2_reserved_prefix,
		"PutObject_dot_segment_key":                                                        PutObject_dot_segment_key,
		"PostObject_dot_segment_key":                                                       PostObject_dot_segment_key,
		"DeleteObjects_dot_segment_key":                                                    DeleteObjects_dot_segment_key,
		"CopyObject_dot_segment_copy_source":                                               CopyObject_dot_segment_copy_source,
		"UploadPartCopy_dot_segment_copy_source":                                           UploadPartCopy_dot_segment_copy_source,
		"PutObject_empty_segment_key":                                                      PutObject_empty_segment_key,
		"GetObject_empty_segment_key":                                                      GetObject_empty_segment_key,
		"DeleteObject_empty_segment_key":                                                   DeleteObject_empty_segment_key,
		"PostObject_empty_segment_key":                                                     PostObject_empty_segment_key,
		"DeleteObjects_empty_segment_key":                                                  DeleteObjects_empty_segment_key,
		"CopyObject_empty_segment_copy_source":                                             CopyObject_empty_segment_copy_source,
		"UploadPartCopy_empty_segment_copy_source":                                         UploadPartCopy_empty_segment_copy_source,
		"CreateMultipartUpload_dir_obj":                                                    CreateMultipartUpload_dir_obj,
		"PutObject_sse_c_not_implemented":                                                  PutObject_sse_c_not_implemented,
		"PutObject_unsupported_sse_not_implemented":                                        PutObject_unsupported_sse_not_implemented,
		"PutObject_sse_c_requires_tls":                                                     PutObject_sse_c_requires_tls,
		"PostObject_sse_c_not_implemented":                                                 PostObject_sse_c_not_implemented,
		"GetObject_sse_c_not_implemented":                                                  GetObject_sse_c_not_implemented,
		"HeadObject_sse_c_not_implemented":                                                 HeadObject_sse_c_not_implemented,
		"GetObjectAttributes_sse_c_not_implemented":                                        GetObjectAttributes_sse_c_not_implemented,
		"CopyObject_sse_c_not_implemented":                                                 CopyObject_sse_c_not_implemented,
		"CreateMultipartUpload_sse_c_not_implemented":                                      CreateMultipartUpload_sse_c_not_implemented,
		"UploadPart_sse_c_not_implemented":                                                 UploadPart_sse_c_not_implemented,
		"UploadPartCopy_sse_c_not_implemented":                                             UploadPartCopy_sse_c_not_implemented,
		"CompleteMultipartUpload_sse_c_not_implemented":                                    CompleteMultipartUpload_sse_c_not_implemented,
		"PutObject_sse_c_invalid_headers":                                                  PutObject_sse_c_invalid_headers,
		"HeadObject_sse_c_invalid_headers":                                                 HeadObject_sse_c_invalid_headers,
		"CopyObject_sse_c_invalid_copy_source_headers":                                     CopyObject_sse_c_invalid_copy_source_headers,
		"IAM_user_access_denied":                                                           IAM_user_access_denied,
		"IAM_userplus_access_denied":                                                       IAM_userplus_access_denied,
		"IAM_userplus_CreateBucket":                                                        IAM_userplus_CreateBucket,
		"IAM_admin_ChangeBucketOwner":                                                      IAM_admin_ChangeBucketOwner,
		"IAM_ChangeBucketOwner_back_to_root":                                               IAM_ChangeBucketOwner_back_to_root,
		"IAM_ListBuckets":                                                                  IAM_ListBuckets,
		"IAM_ListUsers":                                                                    IAM_ListUsers,
		"IAM_CreateBucket_empty_owner_header":                                              IAM_CreateBucket_empty_owner_header,
		"IAM_CreateBucket_non_existing_user":                                               IAM_CreateBucket_non_existing_user,
		"IAM_CreateBucket_success":                                                         IAM_CreateBucket_success,
		"IAM_concurrent_user_updates":                                                      IAM_concurrent_user_updates,
		"AccessControl_default_ACL_user_access_denied":                                     AccessControl_default_ACL_user_access_denied,
		"AccessControl_default_ACL_userplus_access_denied":                                 AccessControl_default_ACL_userplus_access_denied,
		"AccessControl_default_ACL_admin_successful_access":                                AccessControl_default_ACL_admin_successful_access,
		"AccessControl_bucket_resource_single_action":                                      AccessControl_bucket_resource_single_action,
		"AccessControl_bucket_resource_all_action":                                         AccessControl_bucket_resource_all_action,
		"AccessControl_single_object_resource_actions":                                     AccessControl_single_object_resource_actions,
		"AccessControl_multi_statement_policy":                                             AccessControl_multi_statement_policy,
		"AccessControl_bucket_ownership_to_user":                                           AccessControl_bucket_ownership_to_user,
		"AccessControl_root_PutBucketAcl":                                                  AccessControl_root_PutBucketAcl,
		"AccessControl_user_PutBucketAcl_with_policy_access":                               AccessControl_user_PutBucketAcl_with_policy_access,
		"AccessControl_copy_object_with_starting_slash_for_user":                           AccessControl_copy_object_with_starting_slash_for_user,
		"AccessControl_UploadPartCopy_malformed_upload_id_without_source_access":           AccessControl_UploadPartCopy_malformed_upload_id_without_source_access,
		"AccessControl_copy_source_version_id_explicit_deny":                               AccessControl_copy_source_version_id_explicit_deny,
		"AccessControl_copy_source_version_needs_get_object_version":                       AccessControl_copy_source_version_needs_get_object_version,
		"AccessControl_multipart_malformed_upload_id_without_access":                       AccessControl_multipart_malformed_upload_id_without_access,
		"AccessControl_PutObject_with_tagging_policy":                                      AccessControl_PutObject_with_tagging_policy,
		"AccessControl_PutObject_with_legal_hold_policy":                                   AccessControl_PutObject_with_legal_hold_policy,
		"AccessControl_PutObject_with_retention_policy":                                    AccessControl_PutObject_with_retention_policy,
		"AccessControl_CreateMultipartUpload_with_tagging_policy":                          AccessControl_CreateMultipartUpload_with_tagging_policy,
		"AccessControl_CreateMultipartUpload_with_legal_hold_policy":                       AccessControl_CreateMultipartUpload_with_legal_hold_policy,
		"AccessControl_CreateMultipartUpload_with_retention_policy":                        AccessControl_CreateMultipartUpload_with_retention_policy,
		"AccessControl_CopyObject_with_tagging_policy":                                     AccessControl_CopyObject_with_tagging_policy,
		"AccessControl_CopyObject_with_legal_hold_policy":                                  AccessControl_CopyObject_with_legal_hold_policy,
		"AccessControl_CopyObject_with_retention_policy":                                   AccessControl_CopyObject_with_retention_policy,
		"AccessControl_GetObjectAttributes_policy":                                         AccessControl_GetObjectAttributes_policy,
		"AccessControl_GetObjectAttributes_missing_object":                                 AccessControl_GetObjectAttributes_missing_object,
		"AccessControl_dot_segment_key_rejected_before_policy":                             AccessControl_dot_segment_key_rejected_before_policy,
		"AccessControl_bucket_policy_condition_ip_allow":                                   AccessControl_bucket_policy_condition_ip_allow,
		"AccessControl_bucket_policy_condition_ip_deny_no_match":                           AccessControl_bucket_policy_condition_ip_deny_no_match,
		"AccessControl_bucket_policy_condition_not_ip_address_allow":                       AccessControl_bucket_policy_condition_not_ip_address_allow,
		"AccessControl_bucket_policy_condition_not_ip_address_deny":                        AccessControl_bucket_policy_condition_not_ip_address_deny,
		"AccessControl_bucket_policy_condition_explicit_deny_overrides_allow":              AccessControl_bucket_policy_condition_explicit_deny_overrides_allow,
		"AccessControl_bucket_policy_condition_s3_prefix":                                  AccessControl_bucket_policy_condition_s3_prefix,
		"AccessControl_bucket_policy_condition_string_operators":                           AccessControl_bucket_policy_condition_string_operators,
		"AccessControl_bucket_policy_condition_numeric_operators":                          AccessControl_bucket_policy_condition_numeric_operators,
		"AccessControl_bucket_policy_condition_date_operators":                             AccessControl_bucket_policy_condition_date_operators,
		"AccessControl_bucket_policy_condition_bool_operator":                              AccessControl_bucket_policy_condition_bool_operator,
		"AccessControl_bucket_policy_condition_binary_operator":                            AccessControl_bucket_policy_condition_binary_operator,
		"AccessControl_bucket_policy_condition_null_operator":                              AccessControl_bucket_policy_condition_null_operator,
		"AccessControl_bucket_policy_condition_if_none_match_required":                     AccessControl_bucket_policy_condition_if_none_match_required,
		"AccessControl_bucket_policy_condition_if_none_match_copy":                         AccessControl_bucket_policy_condition_if_none_match_copy,
		"AccessControl_bucket_policy_condition_if_none_match_value":                        AccessControl_bucket_policy_condition_if_none_match_value,
		"AccessControl_bucket_policy_condition_if_match_value":                             AccessControl_bucket_policy_condition_if_match_value,
		"AccessControl_bucket_policy_condition_if_match_delete_object":                     AccessControl_bucket_policy_condition_if_match_delete_object,
		"AccessControl_bucket_policy_condition_if_match_versioned_delete":                  AccessControl_bucket_policy_condition_if_match_versioned_delete,
		"AccessControl_bucket_policy_condition_s3_authType_deny":                           AccessControl_bucket_policy_condition_s3_authType_deny,
		"AccessControl_bucket_policy_condition_s3_authType_values":                         AccessControl_bucket_policy_condition_s3_authType_values,
		"AccessControl_bucket_policy_condition_s3_signatureAge":                            AccessControl_bucket_policy_condition_s3_signatureAge,
		"AccessControl_owner_deny_only_policy_keeps_access":                                AccessControl_owner_deny_only_policy_keeps_access,
		"AccessControl_owner_policy_lockout_protection":                                    AccessControl_owner_policy_lockout_protection,
		"AccessControl_acl_grant_with_bucket_policy":                                       AccessControl_acl_grant_with_bucket_policy,
		"AccessControl_acl_grant_excludes_bucket_configuration":                            AccessControl_acl_grant_excludes_bucket_configuration,
		"PublicBucket_default_private_bucket":                                              PublicBucket_default_private_bucket,
		"PublicBucket_public_bucket_policy":                                                PublicBucket_public_bucket_policy,
		"PublicBucket_public_object_policy":                                                PublicBucket_public_object_policy,
		"PublicBucket_public_acl":                                                          PublicBucket_public_acl,
		"PublicBucket_policy_deny_overrides_public_acl":                                    PublicBucket_policy_deny_overrides_public_acl,
		"PublicBucket_post_object_policy":                                                  PublicBucket_post_object_policy,
		"PublicBucket_post_object_policy_deny_overrides_public_acl":                        PublicBucket_post_object_policy_deny_overrides_public_acl,
		"PublicBucket_bucket_policy_condition_signature_keys":                              PublicBucket_bucket_policy_condition_signature_keys,
		"PublicBucket_signed_streaming_payload":                                            PublicBucket_signed_streaming_payload,
		"PublicBucket_incorrect_sha256_hash":                                               PublicBucket_incorrect_sha256_hash,
		"PublicBucket_put_object_tagging":                                                  PublicBucket_put_object_tagging,
		"PublicBucket_put_object_tagging_public_acl":                                       PublicBucket_put_object_tagging_public_acl,
		"PublicBucket_put_object_lock":                                                     PublicBucket_put_object_lock,
		"PublicBucket_put_object_lock_missing_bucket_lock":                                 PublicBucket_put_object_lock_missing_bucket_lock,
		"PublicBucket_put_object_default_retention":                                        PublicBucket_put_object_default_retention,
		"PublicBucket_upload_part_object_lock":                                             PublicBucket_upload_part_object_lock,
		"PublicBucket_post_object_tagging":                                                 PublicBucket_post_object_tagging,
		"PublicBucket_post_object_lock":                                                    PublicBucket_post_object_lock,
		"PublicBucket_get_object_attributes":                                               PublicBucket_get_object_attributes,
		"PublicBucket_object_version_actions":                                              PublicBucket_object_version_actions,
		"PublicBucket_object_version_actions_public_acl":                                   PublicBucket_object_version_actions_public_acl,
		"PutBucketVersioning_non_existing_bucket":                                          PutBucketVersioning_non_existing_bucket,
		"PutBucketVersioning_invalid_status":                                               PutBucketVersioning_invalid_status,
		"PutBucketVersioning_success_enabled":                                              PutBucketVersioning_success_enabled,
		"PutBucketVersioning_success_suspended":                                            PutBucketVersioning_success_suspended,
		"PutBucketVersioning_body_size_limit":                                              PutBucketVersioning_body_size_limit,
		"GetBucketVersioning_non_existing_bucket":                                          GetBucketVersioning_non_existing_bucket,
		"GetBucketVersioning_empty_response":                                               GetBucketVersioning_empty_response,
		"GetBucketVersioning_success":                                                      GetBucketVersioning_success,
		"GetBucketVersioning_non_owner_access_denied":                                      GetBucketVersioning_non_owner_access_denied,
		"GetBucketVersioning_with_policy_access":                                           GetBucketVersioning_with_policy_access,
		"GetBucketVersioning_acl_grant_access_denied":                                      GetBucketVersioning_acl_grant_access_denied,
		"Versioning_DeleteBucket_not_empty":                                                Versioning_DeleteBucket_not_empty,
		"Versioning_PutObject_suspended_null_versionId_obj":                                Versioning_PutObject_suspended_null_versionId_obj,
		"Versioning_PutObject_null_versionId_obj":                                          Versioning_PutObject_null_versionId_obj,
		"Versioning_PutObject_overwrite_null_versionId_obj":                                Versioning_PutObject_overwrite_null_versionId_obj,
		"Versioning_PutObject_success":                                                     Versioning_PutObject_success,
		"Versioning_PutObject_dir_object_new_version_resets_attributes":                    Versioning_PutObject_dir_object_new_version_resets_attributes,
		"Versioning_PutObject_new_version_resets_attributes":                               Versioning_PutObject_new_version_resets_attributes,
		"Versioning_PutObject_over_delete_marker_resets_attributes":                        Versioning_PutObject_over_delete_marker_resets_attributes,
		"Versioning_PutObject_suspended_null_version_resets_attributes":                    Versioning_PutObject_suspended_null_version_resets_attributes,
		"Versioning_PutObject_conditional_writes_over_delete_marker":                       Versioning_PutObject_conditional_writes_over_delete_marker,
		"Versioning_CopyObject_invalid_versionId":                                          Versioning_CopyObject_invalid_versionId,
		"Versioning_CopyObject_encoded_versionid_separator_stays_in_key":                   Versioning_CopyObject_encoded_versionid_separator_stays_in_key,
		"Versioning_CopyObject_success":                                                    Versioning_CopyObject_success,
		"Versioning_CopyObject_non_existing_version_id":                                    Versioning_CopyObject_non_existing_version_id,
		"Versioning_CopyObject_from_an_object_version":                                     Versioning_CopyObject_from_an_object_version,
		"Versioning_CopyObject_from_a_delete_marker":                                       Versioning_CopyObject_from_a_delete_marker,
		"Versioning_CopyObject_to_itself":                                                  Versioning_CopyObject_to_itself,
		"Versioning_CopyObject_to_itself_from_the_current_version":                         Versioning_CopyObject_to_itself_from_the_current_version,
		"Versioning_CopyObject_conditional_writes":                                         Versioning_CopyObject_conditional_writes,
		"Versioning_CopyObject_special_chars":                                              Versioning_CopyObject_special_chars,
		"Versioning_HeadObject_invalid_versionId":                                          Versioning_HeadObject_invalid_versionId,
		"Versioning_HeadObject_non_existing_object_version":                                Versioning_HeadObject_non_existing_object_version,
		"Versioning_HeadObject_invalid_parent":                                             Versioning_HeadObject_invalid_parent,
		"Versioning_HeadObject_success":                                                    Versioning_HeadObject_success,
		"Versioning_not_modified_version_id":                                               Versioning_not_modified_version_id,
		"Versioning_HeadObject_dir_object_versions":                                        Versioning_HeadObject_dir_object_versions,
		"Versioning_HeadObject_without_versionId":                                          Versioning_HeadObject_without_versionId,
		"Versioning_HeadObject_null_versionId_obj":                                         Versioning_HeadObject_null_versionId_obj,
		"Versioning_HeadObject_null_version_without_versionId":                             Versioning_HeadObject_null_version_without_versionId,
		"Versioning_HeadObject_delete_marker":                                              Versioning_HeadObject_delete_marker,
		"Versioning_GetObject_invalid_versionId":                                           Versioning_GetObject_invalid_versionId,
		"Versioning_GetObject_non_existing_object_version":                                 Versioning_GetObject_non_existing_object_version,
		"Versioning_GetObject_success":                                                     Versioning_GetObject_success,
		"Versioning_GetObject_delete_marker_without_versionId":                             Versioning_GetObject_delete_marker_without_versionId,
		"Versioning_GetObject_delete_marker":                                               Versioning_GetObject_delete_marker,
		"Versioning_GetHeadObject_delete_marker_request_options":                           Versioning_GetHeadObject_delete_marker_request_options,
		"Versioning_GetHeadObject_null_delete_marker":                                      Versioning_GetHeadObject_null_delete_marker,
		"Versioning_unversioned_bucket_omits_versionId":                                    Versioning_unversioned_bucket_omits_versionId,
		"Versioning_GetObject_null_version_without_versionId":                              Versioning_GetObject_null_version_without_versionId,
		"Versioning_GetObject_null_versionId_obj":                                          Versioning_GetObject_null_versionId_obj,
		"Versioning_PutObjectTagging_invalid_versionId":                                    Versioning_PutObjectTagging_invalid_versionId,
		"Versioning_PutObjectTagging_non_existing_object_version":                          Versioning_PutObjectTagging_non_existing_object_version,
		"Versioning_PutGetDeleteObjectTagging_delete_marker":                               Versioning_PutGetDeleteObjectTagging_delete_marker,
		"Versioning_GetObjectTagging_invalid_versionId":                                    Versioning_GetObjectTagging_invalid_versionId,
		"Versioning_GetObjectTagging_non_existing_object_version":                          Versioning_GetObjectTagging_non_existing_object_version,
		"Versioning_DeleteObjectTagging_invalid_versionId":                                 Versioning_DeleteObjectTagging_invalid_versionId,
		"Versioning_DeleteObjectTagging_non_existing_object_version":                       Versioning_DeleteObjectTagging_non_existing_object_version,
		"Versioning_PutGetDeleteObjectTagging_success":                                     Versioning_PutGetDeleteObjectTagging_success,
		"Versioning_ObjectTagging_trailing_slash_counterpart":                              Versioning_ObjectTagging_trailing_slash_counterpart,
		"Versioning_GetObjectAttributes_invalid_versionId":                                 Versioning_GetObjectAttributes_invalid_versionId,
		"Versioning_GetObjectAttributes_object_version":                                    Versioning_GetObjectAttributes_object_version,
		"Versioning_GetObjectAttributes_delete_marker":                                     Versioning_GetObjectAttributes_delete_marker,
		"Versioning_DeleteObject_invalid_versionId":                                        Versioning_DeleteObject_invalid_versionId,
		"Versioning_DeleteObject_delete_object_version":                                    Versioning_DeleteObject_delete_object_version,
		"Versioning_DeleteObject_latest_version_with_null_version":                         Versioning_DeleteObject_latest_version_with_null_version,
		"Versioning_DeleteObject_latest_version_null_version_order":                        Versioning_DeleteObject_latest_version_null_version_order,
		"Versioning_DeleteObject_promoted_version_attributes":                              Versioning_DeleteObject_promoted_version_attributes,
		"Versioning_DeleteObject_promoted_version_last_modified":                           Versioning_DeleteObject_promoted_version_last_modified,
		"Versioning_DeleteObject_delete_marker_last_modified":                              Versioning_DeleteObject_delete_marker_last_modified,
		"Versioning_DeleteObject_delete_marker_hidden_version":                             Versioning_DeleteObject_delete_marker_hidden_version,
		"Versioning_DeleteObject_delete_marker_in_flight_read":                             Versioning_DeleteObject_delete_marker_in_flight_read,
		"Versioning_DeleteObject_dir_object_latest_version":                                Versioning_DeleteObject_dir_object_latest_version,
		"Versioning_DeleteObject_non_existing_object":                                      Versioning_DeleteObject_non_existing_object,
		"Versioning_DeleteObject_implicit_dir":                                             Versioning_DeleteObject_implicit_dir,
		"Versioning_DeleteObject_trailing_slash_counterpart":                               Versioning_DeleteObject_trailing_slash_counterpart,
		"Versioning_DeleteObject_delete_a_delete_marker":                                   Versioning_DeleteObject_delete_a_delete_marker,
		"Versioning_DeleteObject_dir_object_with_children":                                 Versioning_DeleteObject_dir_object_with_children,
		"Versioning_Delete_null_versionId_object":                                          Versioning_Delete_null_versionId_object,
		"Versioning_DeleteObject_nested_dir_object":                                        Versioning_DeleteObject_nested_dir_object,
		"Versioning_DeleteObject_non_existing_objects":                                     Versioning_DeleteObject_non_existing_objects,
		"Versioning_DeleteObject_suspended":                                                Versioning_DeleteObject_suspended,
		"Versioning_DeleteObject_never_versioned_bucket":                                   Versioning_DeleteObject_never_versioned_bucket,
		"Versioning_DeleteObject_conditional_delete_marker":                                Versioning_DeleteObject_conditional_delete_marker,
		"Versioning_DeleteObjects_success":                                                 Versioning_DeleteObjects_success,
		"Versioning_DeleteObjects_delete_deleteMarkers":                                    Versioning_DeleteObjects_delete_deleteMarkers,
		"Versioning_DeleteObject_already_deleted_version":                                  Versioning_DeleteObject_already_deleted_version,
		"Versioning_DeleteObjects_already_deleted_version":                                 Versioning_DeleteObjects_already_deleted_version,
		"Versioning_DeleteObjects_never_versioned_bucket":                                  Versioning_DeleteObjects_never_versioned_bucket,
		"Versioning_DeleteObjects_conditional":                                             Versioning_DeleteObjects_conditional,
		"ListObjectVersions_non_existing_bucket":                                           ListObjectVersions_non_existing_bucket,
		"ListObjectVersions_negative_max_keys":                                             ListObjectVersions_negative_max_keys,
		"ListObjectVersions_max_keys_0":                                                    ListObjectVersions_max_keys_0,
		"ListObjectVersions_list_single_object_versions":                                   ListObjectVersions_list_single_object_versions,
		"ListObjectVersions_list_multiple_object_versions":                                 ListObjectVersions_list_multiple_object_versions,
		"ListObjectVersions_dir_object_with_children":                                      ListObjectVersions_dir_object_with_children,
		"ListObjectVersions_multiple_object_versions_truncated":                            ListObjectVersions_multiple_object_versions_truncated,
		"ListObjectVersions_with_delete_markers":                                           ListObjectVersions_with_delete_markers,
		"ListObjectVersions_containing_null_versionId_obj":                                 ListObjectVersions_containing_null_versionId_obj,
		"ListObjectVersions_paginate_null_version":                                         ListObjectVersions_paginate_null_version,
		"ListObjectVersions_key_marker":                                                    ListObjectVersions_key_marker,
		"ListObjectVersions_paginate":                                                      ListObjectVersions_paginate,
		"ListObjectVersions_single_null_versionId_object":                                  ListObjectVersions_single_null_versionId_object,
		"ListObjectVersions_url_encoding":                                                  ListObjectVersions_url_encoding,
		"ListObjectVersions_checksum":                                                      ListObjectVersions_checksum,
		"Versioning_Multipart_Upload_success":                                              Versioning_Multipart_Upload_success,
		"Versioning_Multipart_Upload_overwrite_an_object":                                  Versioning_Multipart_Upload_overwrite_an_object,
		"Versioning_Multipart_Upload_suspended_overwrite_versioned_object":                 Versioning_Multipart_Upload_suspended_overwrite_versioned_object,
		"Versioning_Multipart_Upload_overwrite_keeps_previous_version_metadata":            Versioning_Multipart_Upload_overwrite_keeps_previous_version_metadata,
		"Versioning_Multipart_Upload_conditional_writes_over_delete_marker":                Versioning_Multipart_Upload_conditional_writes_over_delete_marker,
		"Versioning_Multipart_Upload_already_completed":                                    Versioning_Multipart_Upload_already_completed,
		"Versioning_UploadPartCopy_invalid_versionId":                                      Versioning_UploadPartCopy_invalid_versionId,
		"Versioning_UploadPartCopy_encoded_versionid_separator_stays_in_key":               Versioning_UploadPartCopy_encoded_versionid_separator_stays_in_key,
		"Versioning_UploadPartCopy_non_existing_versionId":                                 Versioning_UploadPartCopy_non_existing_versionId,
		"Versioning_UploadPartCopy_from_an_object_version":                                 Versioning_UploadPartCopy_from_an_object_version,
		"Versioning_UploadPartCopy_from_a_delete_marker":                                   Versioning_UploadPartCopy_from_a_delete_marker,
		"Versioning_object_lock_not_enabled_on_bucket_creation":                            Versioning_object_lock_not_enabled_on_bucket_creation,
		"Versioning_Enable_object_lock":                                                    Versioning_Enable_object_lock,
		"Versioning_status_switch_to_suspended_with_object_lock":                           Versioning_status_switch_to_suspended_with_object_lock,
		"Versioning_status_switch_to_suspended_with_object_lock_enabled_later":             Versioning_status_switch_to_suspended_with_object_lock_enabled_later,
		"Versioning_PutObjectRetention_invalid_versionId":                                  Versioning_PutObjectRetention_invalid_versionId,
		"Versioning_PutObjectRetention_non_existing_object_version":                        Versioning_PutObjectRetention_non_existing_object_version,
		"Versioning_GetObjectRetention_invalid_versionId":                                  Versioning_GetObjectRetention_invalid_versionId,
		"Versioning_GetObjectRetention_non_existing_object_version":                        Versioning_GetObjectRetention_non_existing_object_version,
		"Versioning_Put_GetObjectRetention_delete_marker":                                  Versioning_Put_GetObjectRetention_delete_marker,
		"Versioning_Put_GetObjectRetention_success":                                        Versioning_Put_GetObjectRetention_success,
		"Versioning_PutObjectLegalHold_invalid_versionId":                                  Versioning_PutObjectLegalHold_invalid_versionId,
		"Versioning_PutObjectLegalHold_non_existing_object_version":                        Versioning_PutObjectLegalHold_non_existing_object_version,
		"Versioning_GetObjectLegalHold_invalid_versionId":                                  Versioning_GetObjectLegalHold_invalid_versionId,
		"Versioning_GetObjectLegalHold_non_existing_object_version":                        Versioning_GetObjectLegalHold_non_existing_object_version,
		"Versioning_PutGetObjectLegalHold_delete_marker":                                   Versioning_PutGetObjectLegalHold_delete_marker,
		"Versioning_Put_GetObjectLegalHold_success":                                        Versioning_Put_GetObjectLegalHold_success,
		"Versioning_WORM_obj_version_locked_with_legal_hold":                               Versioning_WORM_obj_version_locked_with_legal_hold,
		"Versioning_WORM_dir_object_lock_headers":                                          Versioning_WORM_dir_object_lock_headers,
		"Versioning_WORM_obj_version_locked_with_governance_retention":                     Versioning_WORM_obj_version_locked_with_governance_retention,
		"Versioning_WORM_obj_version_locked_with_compliance_retention":                     Versioning_WORM_obj_version_locked_with_compliance_retention,
		"Versioning_WORM_delete_marker_locked_object_legal_hold":                           Versioning_WORM_delete_marker_locked_object_legal_hold,
		"Versioning_WORM_delete_marker_locked_object_governance_retention":                 Versioning_WORM_delete_marker_locked_object_governance_retention,
		"Versioning_WORM_delete_marker_locked_object_compliance_retention":                 Versioning_WORM_delete_marker_locked_object_compliance_retention,
		"Versioning_WORM_PutObject_overwrite_locked_object":                                Versioning_WORM_PutObject_overwrite_locked_object,
		"Versioning_WORM_CopyObject_overwrite_locked_object":                               Versioning_WORM_CopyObject_overwrite_locked_object,
		"Versioning_WORM_CopyObject_to_itself_locked_object":                               Versioning_WORM_CopyObject_to_itself_locked_object,
		"Versioning_WORM_CompleteMultipartUpload_overwrite_locked_object":                  Versioning_WORM_CompleteMultipartUpload_overwrite_locked_object,
		"Versioning_WORM_remove_delete_marker_under_bucket_default_retention":              Versioning_WORM_remove_delete_marker_under_bucket_default_retention,
		"Versioning_WORM_trailing_slash_counterpart":                                       Versioning_WORM_trailing_slash_counterpart,
		"Versioning_WORM_null_version_locked_with_legal_hold":                              Versioning_WORM_null_version_locked_with_legal_hold,
		"Versioning_WORM_PutObject_new_version_lock_settings":                              Versioning_WORM_PutObject_new_version_lock_settings,
		"Versioning_WORM_DeleteObject_promoted_version_lock_settings":                      Versioning_WORM_DeleteObject_promoted_version_lock_settings,
		"Versioning_AccessControl_GetObjectVersion":                                        Versioning_AccessControl_GetObjectVersion,
		"Versioning_AccessControl_HeadObjectVersion":                                       Versioning_AccessControl_HeadObjectVersion,
		"Versioning_AccessControl_object_tagging_policy":                                   Versioning_AccessControl_object_tagging_policy,
		"Versioning_AccessControl_DeleteObject_policy":                                     Versioning_AccessControl_DeleteObject_policy,
		"Versioning_AccessControl_GetObjectAttributes_policy":                              Versioning_AccessControl_GetObjectAttributes_policy,
		"Versioning_concurrent_upload_object":                                              Versioning_concurrent_upload_object,
		"RouterPutPartNumberWithoutUploadId":                                               RouterPutPartNumberWithoutUploadId,
		"RouterPostRoot":                                                                   RouterPostRoot,
		"RouterPostObjectWithoutQuery":                                                     RouterPostObjectWithoutQuery,
		"RouterPUTObjectOnlyUploadId":                                                      RouterPUTObjectOnlyUploadId,
		"RouterGetUploadsWithKey":                                                          RouterGetUploadsWithKey,
		"RouterCopySourceNotAllowed":                                                       RouterCopySourceNotAllowed,
		"RouterListVersionsWithKey":                                                        RouterListVersionsWithKey,
		"RouterUploadsWithUploadId":                                                        RouterUploadsWithUploadId,
		"RouterObjectAnnotationNotImplemented":                                             RouterObjectAnnotationNotImplemented,
		"RouterRenameObjectNotImplemented":                                                 RouterRenameObjectNotImplemented,
		"RouterObjectTorrentMethodNotAllowed":                                              RouterObjectTorrentMethodNotAllowed,
		"RouterPartMethodNotAllowed":                                                       RouterPartMethodNotAllowed,
		"RouterInvalidURLEscape":                                                           RouterInvalidURLEscape,
		"UnsignedStreaminPayloadTrailer_malformed_trailer":                                 UnsignedStreaminPayloadTrailer_malformed_trailer,
		"UnsignedStreamingPayloadTrailer_aborted_connection":                               UnsignedStreamingPayloadTrailer_aborted_connection,
		"UnsignedStreamingPayloadTrailer_missing_invalid_dec_content_length":               UnsignedStreamingPayloadTrailer_missing_invalid_dec_content_length,
		"UnsignedStreamingPayloadTrailer_invalid_trailing_checksum":                        UnsignedStreamingPayloadTrailer_invalid_trailing_checksum,
		"UnsignedStreamingPayloadTrailer_incorrect_trailing_checksum":                      UnsignedStreamingPayloadTrailer_incorrect_trailing_checksum,
		"UnsignedStreamingPayloadTrailer_multiple_checksum_headers":                        UnsignedStreamingPayloadTrailer_multiple_checksum_headers,
		"UnsignedStreamingPayloadTrailer_sdk_algo_and_trailer_mismatch":                    UnsignedStreamingPayloadTrailer_sdk_algo_and_trailer_mismatch,
		"UnsignedStreamingPayloadTrailer_incomplete_body":                                  UnsignedStreamingPayloadTrailer_incomplete_body,
		"UnsignedStreamingPayloadTrailer_trailer_line_too_long":                            UnsignedStreamingPayloadTrailer_trailer_line_too_long,
		"UnsignedStreamingPayloadTrailer_invalid_chunk_size":                               UnsignedStreamingPayloadTrailer_invalid_chunk_size,
		"UnsignedStreamingPayloadTrailer_content_length_payload_size_mismatch":             UnsignedStreamingPayloadTrailer_content_length_payload_size_mismatch,
		"UnsignedStreamingPayloadTrailer_no_trailer_should_calculate_crc64nvme":            UnsignedStreamingPayloadTrailer_no_trailer_should_calculate_crc64nvme,
		"UnsignedStreamingPayloadTrailer_no_payload_trailer_only_headers":                  UnsignedStreamingPayloadTrailer_no_payload_trailer_only_headers,
		"UnsignedStreamingPayloadTrailer_success_both_sdk_algo_and_trailer":                UnsignedStreamingPayloadTrailer_success_both_sdk_algo_and_trailer,
		"UnsignedStreamingPayloadTrailer_strips_aws_chunked_content_encoding":              UnsignedStreamingPayloadTrailer_strips_aws_chunked_content_encoding,
		"UnsignedStreamingPayloadTrailer_UploadPart_no_trailer_composite_checksum":         UnsignedStreamingPayloadTrailer_UploadPart_no_trailer_composite_checksum,
		"UnsignedStreamingPayloadTrailer_UploadPart_no_trailer_full_object":                UnsignedStreamingPayloadTrailer_UploadPart_no_trailer_full_object,
		"UnsignedStreamingPayloadTrailer_UploadPart_trailer_and_mp_algo_mismatch":          UnsignedStreamingPayloadTrailer_UploadPart_trailer_and_mp_algo_mismatch,
		"UnsignedStreamingPayloadTrailer_UploadPart_success_with_trailer":                  UnsignedStreamingPayloadTrailer_UploadPart_success_with_trailer,
		"UnsignedStreamingPayloadTrailer_content_md5_with_trailer":                         UnsignedStreamingPayloadTrailer_content_md5_with_trailer,
		"UnsignedStreamingPayloadTrailer_content_md5_and_trailer_bad_digest":               UnsignedStreamingPayloadTrailer_content_md5_and_trailer_bad_digest,
		"UnsignedStreamingPayloadTrailer_UploadPart_content_md5_with_trailer":              UnsignedStreamingPayloadTrailer_UploadPart_content_md5_with_trailer,
		"UnsignedStreamingPayloadTrailer_UploadPart_content_md5_mp_algo_mismatch":          UnsignedStreamingPayloadTrailer_UploadPart_content_md5_mp_algo_mismatch,
		"UnsignedStreamingPayloadTrailer_not_allowed":                                      UnsignedStreamingPayloadTrailer_not_allowed,
		"SignedStreamingPayload_invalid_encoding":                                          SignedStreamingPayload_invalid_encoding,
		"SignedStreamingPayload_invalid_chunk_size":                                        SignedStreamingPayload_invalid_chunk_size,
		"SignedStreamingPayload_decoded_content_length_mismatch":                           SignedStreamingPayload_decoded_content_length_mismatch,
		"SignedStreamingPayloadTrailer_malformed_trailer":                                  SignedStreamingPayloadTrailer_malformed_trailer,
		"SignedStreamingPayloadTrailer_incomplete_body":                                    SignedStreamingPayloadTrailer_incomplete_body,
		"SignedStreamingPayloadTrailer_missing_x_amz_trailer_header":                       SignedStreamingPayloadTrailer_missing_x_amz_trailer_header,
		"SignedStreamingPayloadTrailer_invalid_checksum":                                   SignedStreamingPayloadTrailer_invalid_checksum,
		"SignedStreamingPayloadTrailer_bad_digest":                                         SignedStreamingPayloadTrailer_bad_digest,
		"SignedStreamingPayloadTrailer_success":                                            SignedStreamingPayloadTrailer_success,
		"NoAclMode_CreateBucket_with_acl":                                                  NoAclMode_CreateBucket_with_acl,
		"NoAclMode_PutBucketAcl":                                                           NoAclMode_PutBucketAcl,
		"ListBucketsAccessible_policy_shared_bucket":                                       ListBucketsAccessible_policy_shared_bucket,
		"ListBucketsAccessible_acl_shared_bucket":                                          ListBucketsAccessible_acl_shared_bucket,
		"ListBucketsAccessible_public_bucket_hidden":                                       ListBucketsAccessible_public_bucket_hidden,
		"ListBucketsAccessible_deny_hides_bucket":                                          ListBucketsAccessible_deny_hides_bucket,
		"ListBucketsAccessible_prefix_scoped_grant":                                        ListBucketsAccessible_prefix_scoped_grant,
		"ListBucketsAccessible_signature_scoped_grant":                                     ListBucketsAccessible_signature_scoped_grant,
		"ListBucketsAccessible_pagination":                                                 ListBucketsAccessible_pagination,
		"ListBucketsAccessible_root_and_admin_unchanged":                                   ListBucketsAccessible_root_and_admin_unchanged,
		"ListBucketsAll_user_lists_every_bucket":                                           ListBucketsAll_user_lists_every_bucket,
		"ListBucketsAll_pagination":                                                        ListBucketsAll_pagination,
		"ListBucketsAll_root_and_admin_unchanged":                                          ListBucketsAll_root_and_admin_unchanged,
		"Server_large_http_header":                                                         Server_large_http_header,
		"PostObject_invalid_content_type":                                                  PostObject_invalid_content_type,
		"PostObject_missing_boundary":                                                      PostObject_missing_boundary,
		"PostObject_partial_auth_fields":                                                   PostObject_partial_auth_fields,
		"PostObject_invalid_algorithm":                                                     PostObject_invalid_algorithm,
		"PostObject_invalid_date":                                                          PostObject_invalid_date,
		"PostObject_invalid_credential_format":                                             PostObject_invalid_credential_format,
		"PostObject_incorrect_region":                                                      PostObject_incorrect_region,
		"PostObject_non_existing_access_key":                                               PostObject_non_existing_access_key,
		"PostObject_signature_mismatch":                                                    PostObject_signature_mismatch,
		"PostObject_expired_due_to_date":                                                   PostObject_expired_due_to_date,
		"PostObject_access_denied":                                                         PostObject_access_denied,
		"PostObject_bucket_policy_object_resource":                                         PostObject_bucket_policy_object_resource,
		"PostObject_bucket_policy_explicit_deny":                                           PostObject_bucket_policy_explicit_deny,
		"PostObject_tagging_requires_put_object_tagging":                                   PostObject_tagging_requires_put_object_tagging,
		"PostObject_tagging_bucket_policy_explicit_deny":                                   PostObject_tagging_bucket_policy_explicit_deny,
		"PostObject_empty_tag_set_requires_only_put_object":                                PostObject_empty_tag_set_requires_only_put_object,
		"PostObject_invalid_object_names":                                                  PostObject_invalid_object_names,
		"PostObject_policy_access_control":                                                 PostObject_policy_access_control,
		"PostObject_policy_expired":                                                        PostObject_policy_expired,
		"PostObject_invalid_policy_document":                                               PostObject_invalid_policy_document,
		"PostObject_policy_condition_key_mismatch":                                         PostObject_policy_condition_key_mismatch,
		"PostObject_policy_extra_field":                                                    PostObject_policy_extra_field,
		"PostObject_policy_missing_bucket_condition":                                       PostObject_policy_missing_bucket_condition,
		"PostObject_policy_content_length_too_large":                                       PostObject_policy_content_length_too_large,
		"PostObject_policy_content_length_too_small":                                       PostObject_policy_content_length_too_small,
		"PostObject_success":                                                               PostObject_success,
		"PostObject_success_status_200":                                                    PostObject_success_status_200,
		"PostObject_success_status_201":                                                    PostObject_success_status_201,
		"PostObject_should_ignore_anything_after_file":                                     PostObject_should_ignore_anything_after_file,
		"PostObject_success_with_meta_properties":                                          PostObject_success_with_meta_properties,
		"PostObject_default_content_type":                                                  PostObject_default_content_type,
		"PostObject_invalid_website_redirect_location":                                     PostObject_invalid_website_redirect_location,
		"PostObject_invalid_tagging":                                                       PostObject_invalid_tagging,
		"PostObject_success_with_tagging":                                                  PostObject_success_with_tagging,
		"PostObject_invalid_checksum_value":                                                PostObject_invalid_checksum_value,
		"PostObject_invalid_checksum_algorithm":                                            PostObject_invalid_checksum_algorithm,
		"PostObject_multiple_checksum_headers":                                             PostObject_multiple_checksum_headers,
		"PostObject_checksums_success":                                                     PostObject_checksums_success,
		"PostObject_success_double_dash_boundary":                                          PostObject_success_double_dash_boundary,
		"PostObject_file_without_filename":                                                 PostObject_file_without_filename,
		"PostObject_file_before_key":                                                       PostObject_file_before_key,
		"PostObject_ignores_fields_after_file":                                             PostObject_ignores_fields_after_file,
		"PostObject_content_length_range_fields_after_file":                                PostObject_content_length_range_fields_after_file,
		"PostObject_content_length_range_large_file":                                       PostObject_content_length_range_large_file,
		"PostObject_content_length_range_under_min_keeps_object":                           PostObject_content_length_range_under_min_keeps_object,
		"PostObject_content_length_range_body_without_final_crlf":                          PostObject_content_length_range_body_without_final_crlf,
		"PostObject_short_closing_boundary_keeps_object":                                   PostObject_short_closing_boundary_keeps_object,
		"PostObject_small_file_with_short_closing_boundary":                                PostObject_small_file_with_short_closing_boundary,
		"PostObject_small_file_with_field_after_file":                                      PostObject_small_file_with_field_after_file,
		"PostObject_empty_file_with_field_after_file":                                      PostObject_empty_file_with_field_after_file,
		"PostObject_preamble_and_folded_header":                                            PostObject_preamble_and_folded_header,
		"PostObject_data_before_file_limit":                                                PostObject_data_before_file_limit,
		"PostObject_object_lock_success":                                                   PostObject_object_lock_success,
		"PostObject_object_lock_invalid_fields":                                            PostObject_object_lock_invalid_fields,
		"PostObject_object_lock_missing_bucket_config":                                     PostObject_object_lock_missing_bucket_config,
		"PostObject_object_lock_default_retention":                                         PostObject_object_lock_default_retention,
	}
}
