// Copyright 2026 Versity Software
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
	"bytes"
	"encoding/json"
	"fmt"
)

// documentElements are the elements a bucket policy document may carry at its
// top level, mapped as in statementElements.
var documentElements = map[string]string{
	"Version":   "Version",
	"Id":        "Id",
	"Statement": "Statement",
}

// statementElements maps every element a bucket policy statement may carry
// to the element it is an instance of: NotAction is an instance of Action,
// so a statement holds one of the two. Names are case-sensitive, as S3
// reads them.
var statementElements = map[string]string{
	"Sid":          "Sid",
	"Effect":       "Effect",
	"Principal":    "Principal",
	"NotPrincipal": "Principal",
	"Action":       "Action",
	"NotAction":    "Action",
	"Resource":     "Resource",
	"NotResource":  "Resource",
	"Condition":    "Condition",
}

// requiredElements are the elements S3 reports missing before it looks at
// any element's value, in the order it reports them. A missing Resource is
// reported later, by BucketPolicyItem.Validate.
var requiredElements = []string{"Effect", "Principal", "Action"}

// validatePolicyElements checks which elements a bucket policy document and
// its statements carry. Decoding the document can't: it ignores an element it
// doesn't know and keeps the last of two instances, so a restriction written
// in a misspelled or repeated element would be stored without ever being
// enforced.
//
// Two Statement elements are worse. Decoding takes "statement" for one too,
// and reads the second list into the first one's statements, leaving in them
// whatever the second doesn't set. The policy enforced would then be neither
// of the lists written. Past the check of the document's own elements there
// is one list, so the statements checked here are the ones enforced.
//
// It applies to a policy being stored only. A stored one may predate these
// checks, and with them the Not elements, whose values nothing looked at.
// It still has to be evaluated, and its bucket's owner to be able to replace
// it, so decoding takes a malformed Not element for an absent one, which is
// what it was then.
//
// A document that doesn't have the shape of a policy is left to the parser
// to refuse.
func validatePolicyElements(policyBin []byte) error {
	names, values, ok := objectMembers(policyBin)
	if !ok {
		return nil
	}
	// a missing Statement is left to the parser as well
	if err := validateElementNames(names, documentElements, nil); err != nil {
		return err
	}

	var statements []json.RawMessage
	if err := json.Unmarshal(values["Statement"], &statements); err != nil {
		return nil
	}
	for _, statement := range statements {
		if err := validateStatementElements(statement); err != nil {
			return err
		}
	}
	return nil
}

// validateElementNames checks the element names an object carries against
// the elements it may carry, each at most once, and those it has to.
func validateElementNames(names []string, elements map[string]string, required []string) error {
	seen := make(map[string]int, len(names))
	for _, name := range names {
		element, known := elements[name]
		if !known {
			//lint:ignore ST1005 Reason: This error message is intended for end-user clarity and follows their expectations
			return fmt.Errorf("Unknown field %s", name)
		}
		seen[element]++
	}
	for _, element := range required {
		if seen[element] == 0 {
			//lint:ignore ST1005 Reason: This error message is intended for end-user clarity and follows their expectations
			return fmt.Errorf("Missing required field %s", element)
		}
	}
	for _, name := range names {
		if element := elements[name]; seen[element] > 1 {
			//lint:ignore ST1005 Reason: This error message is intended for end-user clarity and follows their expectations
			return fmt.Errorf("Statement/policy already has instance of %s", element)
		}
	}
	return nil
}

func validateStatementElements(statement json.RawMessage) error {
	names, values, ok := objectMembers(statement)
	if !ok {
		return nil
	}
	if err := validateElementNames(names, statementElements, requiredElements); err != nil {
		return err
	}

	if value, ok := values["NotPrincipal"]; ok {
		if err := validateNotPrincipalValue(value); err != nil {
			return err
		}
	}
	if value, ok := values["NotAction"]; ok {
		switch string(value) {
		case "null":
			return policyErrInvalidSyntax
		case `""`, "[]":
			return policyErrEmptyNotAction
		}
	}
	if value, ok := values["NotResource"]; ok {
		switch string(value) {
		case "null":
			return policyErrInvalidSyntax
		case "[]":
			return policyErrResourceMismatch
		}
	}

	if value, ok := values["NotPrincipal"]; ok {
		// decoded, as JSON has more than one spelling for the same string
		var effect BucketPolicyAccessType
		if err := json.Unmarshal(values["Effect"], &effect); err == nil && effect == BucketPolicyAccessTypeAllow {
			return policyErrAllowNotPrincipal
		}
		if _, err := notPrincipalNames(value); err != nil {
			return err
		}
	}
	for _, name := range []string{"NotAction", "NotResource"} {
		if value, ok := values[name]; ok {
			if err := new(policyStrings).UnmarshalJSON(value); err != nil {
				return err
			}
		}
	}
	return nil
}

// validateNotPrincipalValue checks the parts of a NotPrincipal value that
// decoding it drops: that it names somebody, and names them under a key the
// gateway can enforce. A Service or Federated principal names nobody here,
// so one alone would make the Deny cover every caller, where S3's covers
// none.
func validateNotPrincipalValue(value json.RawMessage) error {
	switch string(value) {
	case "null":
		return policyErrInvalidSyntax
	case `""`, "[]", "{}":
		return policyErrEmptyNotPrincipal
	}

	names, values, ok := objectMembers(value)
	if !ok {
		return nil
	}
	for _, name := range names {
		switch name {
		case "AWS", "Service", "Federated", "CanonicalUser":
		default:
			return policyErrInvalidSyntax
		}
	}
	switch string(values["AWS"]) {
	case "":
		return policyErrInvalidPrincipal
	case "null":
		return policyErrInvalidSyntax
	case "[]":
		return policyErrEmptyPrincipal
	}
	return nil
}

// objectMembers returns the member names of the JSON object data, in the
// order they are written and with repeated ones kept, and the compacted
// value of each. ok is false when data is not an object.
func objectMembers(data json.RawMessage) (names []string, values map[string]json.RawMessage, ok bool) {
	dec := json.NewDecoder(bytes.NewReader(data))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, nil, false
	}

	values = make(map[string]json.RawMessage)
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, nil, false
		}
		name, isString := tok.(string)
		if !isString {
			return nil, nil, false
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return nil, nil, false
		}
		var compacted bytes.Buffer
		if err := json.Compact(&compacted, value); err != nil {
			return nil, nil, false
		}
		names = append(names, name)
		values[name] = compacted.Bytes()
	}
	return names, values, true
}

// policyStrings is the value of an element written as one string or as a
// list of them. A null is the element being absent.
type policyStrings []string

func (p *policyStrings) UnmarshalJSON(data []byte) error {
	var single *string
	if err := json.Unmarshal(data, &single); err == nil {
		*p = nil
		if single != nil {
			*p = policyStrings{*single}
		}
		return nil
	}

	var list []*string
	if err := json.Unmarshal(data, &list); err != nil {
		return policyErrInvalidSyntax
	}
	*p = make(policyStrings, 0, len(list))
	for _, s := range list {
		if s == nil {
			return policyErrInvalidSyntax
		}
		*p = append(*p, *s)
	}
	return nil
}
