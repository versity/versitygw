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

package auth

import (
	"encoding/json"
	"slices"
	"strings"
)

type Resources map[string]struct{}

const ResourceArnPrefix = "arn:aws:s3:::"

// Override UnmarshalJSON method to decode both []string and string properties
func (r *Resources) UnmarshalJSON(data []byte) error {
	ss := []string{}
	var err error
	if err = json.Unmarshal(data, &ss); err == nil {
		if len(ss) == 0 {
			return policyErrInvalidResource
		}
		*r = make(Resources)
		for _, s := range ss {
			err = r.Add(s)
			if err != nil {
				return err
			}
		}
	} else {
		var s string
		if err = json.Unmarshal(data, &s); err == nil {
			if s == "" {
				return policyErrInvalidResource
			}
			*r = make(Resources)
			err = r.Add(s)
			if err != nil {
				return err
			}
		}
	}

	return err
}

// Adds and validates a new resource to Resources map
func (r Resources) Add(rc string) error {
	ok, pattern := isValidResource(rc)
	if !ok {
		return policyErrInvalidResource
	}

	r[pattern] = struct{}{}

	return nil
}

// Checks if the resources contain object pattern
func (r Resources) ContainsObjectPattern() bool {
	for resource := range r {
		if resource == "*" || strings.Contains(resource, "/") {
			return true
		}
	}

	return false
}

// Checks if the resources contain bucket pattern
func (r Resources) ContainsBucketPattern() bool {
	for resource := range r {
		if resource == "*" || !strings.Contains(resource, "/") {
			return true
		}
	}

	return false
}

// Bucket resources should start with bucket name: arn:aws:s3:::MyBucket/*
func (r Resources) Validate(bucket string) error {
	for resource := range r {
		if !strings.HasPrefix(resource, bucket) {
			return policyErrInvalidResource
		}
	}

	return nil
}

func (r Resources) FindMatch(resource string, normalizer objectKeyNormalizer) bool {
	for res := range r {
		if r.Match(res, resource, normalizer) {
			return true
		}
	}

	return false
}

// NotResources is the NotResource element of a statement, which covers every
// resource but the ones these patterns match. Unlike a Resource, a pattern
// may name anything, and is matched against the whole resource ARN: "*"
// matches every resource, and another bucket's ARN none of this one's.
type NotResources policyStrings

// UnmarshalJSON reads a malformed value as the element being absent, see
// validatePolicyElements.
func (n *NotResources) UnmarshalJSON(data []byte) error {
	if (*policyStrings)(n).UnmarshalJSON(data) != nil {
		*n = nil
	}
	return nil
}

// Validate refuses patterns that together exclude both the bucket and all of
// its objects, as S3 does: the statement could never apply.
func (n NotResources) Validate(bucket string) error {
	if len(n) == 0 {
		return nil
	}
	if coversBucket, coversObjects := n.leaves(bucket); !coversBucket && !coversObjects {
		return policyErrInvalidResource
	}
	return nil
}

// leaves reports whether a statement of bucket's policy still covers the
// bucket itself, and any object in it, the way S3 decides that when the
// policy is stored: the bucket is left only when every pattern is one for
// objects of this bucket, and objects are left unless a pattern names all
// of them. This is coarser than matching the patterns, which evaluating the
// policy does: "*" leaves the objects here, though it excludes them all.
func (n NotResources) leaves(bucket string) (coversBucket, coversObjects bool) {
	coversBucket, coversObjects = true, true
	for _, pattern := range n {
		key, ok := strings.CutPrefix(pattern, ResourceArnPrefix+bucket+"/")
		if !ok || key == "" {
			coversBucket = false
			continue
		}
		if strings.Contains(key, "*") && strings.Trim(key, "*?") == "" {
			coversObjects = false
		}
	}
	return coversBucket, coversObjects
}

// FindMatch reports whether resource is one of those excluded.
func (n NotResources) FindMatch(resource string, normalizer objectKeyNormalizer) bool {
	return slices.ContainsFunc(n, func(pattern string) bool {
		// the prefix is no part of the name the backend normalizes
		var prefix string
		if name, ok := strings.CutPrefix(pattern, ResourceArnPrefix); ok {
			prefix, pattern = ResourceArnPrefix, name
		}
		return matchPattern(prefix+normalizePolicyResource(pattern, normalizer), ResourceArnPrefix+resource)
	})
}

// Match matches the given input resource with the pattern
func (r Resources) Match(pattern, input string, normalizer objectKeyNormalizer) bool {
	return matchPattern(normalizePolicyResource(pattern, normalizer), input)
}

func normalizePolicyResource(resource string, normalizeObjectKey objectKeyNormalizer) string {
	bucket, key, ok := strings.Cut(resource, "/")
	if !ok {
		return resource
	}

	return bucket + "/" + normalizePolicyObjectKey(bucket, key, normalizeObjectKey)
}

// Checks the resource to have arn prefix and not starting with /
func isValidResource(rc string) (isValid bool, pattern string) {
	if !strings.HasPrefix(rc, ResourceArnPrefix) {
		return false, ""
	}

	res := strings.TrimPrefix(rc, ResourceArnPrefix)
	if res == "" {
		return false, ""
	}
	// The resource can't start with / (bucket name comes first)
	if strings.HasPrefix(res, "/") {
		return false, ""
	}

	return true, res
}
