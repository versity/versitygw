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
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"slices"
	"strings"

	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/versity/versitygw/backend"
	"github.com/versity/versitygw/debuglogger"
	"github.com/versity/versitygw/s3err"
)

// The URIs that name the predefined Amazon S3 groups in a grant
const (
	allUsersGroupURI           = "http://acs.amazonaws.com/groups/global/AllUsers"
	authenticatedUsersGroupURI = "http://acs.amazonaws.com/groups/global/AuthenticatedUsers"
	logDeliveryGroupURI        = "http://acs.amazonaws.com/groups/s3/LogDelivery"
)

// allUsersGroup is the Access of a stored grant to the AllUsers group, the
// only group the gateway supports
const allUsersGroup = "all-users"

type ACL struct {
	Owner    string
	Grantees []Grantee
}

// IsPublic reports whether the acl grants permission to the AllUsers group,
// either directly or through FULL_CONTROL
func (acl *ACL) IsPublic(permission Permission) bool {
	for _, grt := range acl.Grantees {
		if grt.Type == types.TypeGroup && grt.Access == allUsersGroup &&
			(grt.Permission == permission || grt.Permission == PermissionFullControl) {
			return true
		}
	}

	return false
}

type Grantee struct {
	Permission Permission
	Access     string
	Type       types.Type
}

type GetBucketAclOutput struct {
	XMLName           xml.Name `xml:"http://s3.amazonaws.com/doc/2006-03-01/ AccessControlPolicy"`
	Owner             *types.Owner
	AccessControlList AccessControlList
}

type PutBucketAclInput struct {
	Bucket              *string
	ACL                 types.BucketCannedACL
	AccessControlPolicy *AccessControlPolicy
	GrantFullControl    *string
	GrantRead           *string
	GrantReadACP        *string
	GrantWrite          *string
	GrantWriteACP       *string
}

type AccessControlPolicy struct {
	AccessControlList AccessControlList `xml:"AccessControlList"`
	Owner             *types.Owner
}

// Validate checks an AccessControlPolicy request body in the order S3 does:
// the shape of every grant and the Owner ID element first, then the URI of
// each group grantee, in order, and then the Owner ID's value.
func (acp *AccessControlPolicy) Validate() error {
	if !acp.AccessControlList.isValid() {
		return s3err.GetAPIError(s3err.ErrMalformedACL)
	}

	// The Owner and its ID element can't be missing
	if acp.Owner == nil || acp.Owner.ID == nil {
		return s3err.GetAPIError(s3err.ErrMalformedACL)
	}

	for _, grt := range acp.AccessControlList.Grants {
		if grt.Grantee.Type == types.TypeGroup {
			if _, err := groupAccess(grt.Grantee.URI); err != nil {
				return err
			}
		}
	}

	// The Owner ID can't be empty
	if *acp.Owner.ID == "" {
		return s3err.GetAPIError(s3err.ErrMalformedACL)
	}

	return nil
}

type AccessControlList struct {
	Grants []Grant `xml:"Grant"`
}

// Validates the AccessControlList
func (acl *AccessControlList) isValid() bool {
	for _, el := range acl.Grants {
		if !el.isValid() {
			return false
		}
	}

	return true
}

type Permission string

const (
	PermissionFullControl Permission = "FULL_CONTROL"
	PermissionWrite       Permission = "WRITE"
	PermissionWriteAcp    Permission = "WRITE_ACP"
	PermissionRead        Permission = "READ"
	PermissionReadAcp     Permission = "READ_ACP"
)

// Check if the permission is valid
func (p Permission) isValid() bool {
	return p == PermissionFullControl ||
		p == PermissionRead ||
		p == PermissionReadAcp ||
		p == PermissionWrite ||
		p == PermissionWriteAcp
}

type Grant struct {
	Grantee    *Grt       `xml:"Grantee"`
	Permission Permission `xml:"Permission"`
}

// Checks if Grant is valid
func (g *Grant) isValid() bool {
	return g.Permission.isValid() && g.Grantee.isValid()
}

// Grt is a grantee. A CanonicalUser grantee is named by its ID and a Group
// grantee by its URI.
type Grt struct {
	XMLNS string     `xml:"xmlns:xsi,attr"`
	Type  types.Type `xml:"xsi:type,attr"`
	ID    string     `xml:"ID,omitempty"`
	URI   string     `xml:"URI,omitempty"`

	// elems counts the child elements a request body gave the grantee
	elems granteeElems
}

// granteeElems counts the child elements of a grantee in a request body
type granteeElems struct {
	id, uri, displayName, other int
}

// Custom Unmarshalling for Grt to parse xsi:type properly
func (g *Grt) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	// Iterate through the XML tokens to process the attributes
	for _, attr := range start.Attr {
		// Check if the attribute is xsi:type and belongs to the xsi namespace
		if attr.Name.Space == "http://www.w3.org/2001/XMLSchema-instance" && attr.Name.Local == "type" {
			g.Type = types.Type(attr.Value)
			// S3 also takes the Group type in lower case, and stores it as
			// Group, while every other type has to match its case
			if g.Type == "group" {
				g.Type = types.TypeGroup
			}
		}
		// Handle xmlns:xsi
		if attr.Name.Local == "xmlns:xsi" {
			g.XMLNS = attr.Value
		}
	}

	// Decode the inner XML elements ID and URI, and count every child
	// element, so that isValid can check the grantee's shape
	for {
		t, err := d.Token()
		if err != nil {
			return err
		}

		switch se := t.(type) {
		case xml.StartElement:
			switch se.Name.Local {
			case "ID":
				g.elems.id++
				if err := d.DecodeElement(&g.ID, &se); err != nil {
					return err
				}
			case "URI":
				g.elems.uri++
				if err := d.DecodeElement(&g.URI, &se); err != nil {
					return err
				}
			case "DisplayName":
				g.elems.displayName++
				if err := d.Skip(); err != nil {
					return err
				}
			default:
				g.elems.other++
				if err := d.Skip(); err != nil {
					return err
				}
			}
		case xml.EndElement:
			if se.Name.Local == start.Name.Local {
				return nil
			}
		}
	}
}

// Validates the shape of a Grt decoded from a request body, as S3 does: a
// CanonicalUser grantee has one ID and may have a DisplayName, and a Group
// grantee has one URI and nothing else. Only these two types are supported
// in the gateway. The group URI itself is checked by groupAccess.
func (g *Grt) isValid() bool {
	if g == nil {
		return false
	}

	switch g.Type {
	case types.TypeCanonicalUser:
		return g.elems.id == 1 && g.ID != "" && g.elems.uri == 0 &&
			g.elems.displayName <= 1 && g.elems.other == 0
	case types.TypeGroup:
		return g.elems == granteeElems{uri: 1}
	default:
		return false
	}
}

// groupAccess returns the stored Access for a grant to the group named by
// uri. AuthenticatedUsers and LogDelivery are valid S3 groups, but the
// gateway has no way to enforce a grant to either.
func groupAccess(uri string) (string, error) {
	switch uri {
	case allUsersGroupURI:
		return allUsersGroup, nil
	case authenticatedUsersGroupURI, logDeliveryGroupURI:
		debuglogger.Logf("unsupported acl group grantee: %v", uri)
		return "", s3err.GetAPIError(s3err.ErrNotImplemented)
	default:
		debuglogger.Logf("invalid acl group grantee uri: %v", uri)
		return "", s3err.GetInvalidArgumentErr(s3err.InvalidArgGroupURI, uri)
	}
}

// groupURI returns the URI that names the group of a stored group grant
func groupURI(access string) string {
	if access == allUsersGroup {
		return allUsersGroupURI
	}

	return access
}

func ParseACL(data []byte) (ACL, error) {
	if len(data) == 0 {
		return ACL{}, nil
	}

	var acl ACL
	if err := json.Unmarshal(data, &acl); err != nil {
		return acl, fmt.Errorf("parse acl: %w", err)
	}
	return acl, nil
}

func ParseACLOutput(data []byte, owner string) (GetBucketAclOutput, error) {
	grants := []Grant{}

	if len(data) == 0 {
		return GetBucketAclOutput{
			Owner: &types.Owner{
				ID: &owner,
			},
			AccessControlList: AccessControlList{
				Grants: grants,
			},
		}, nil
	}

	var acl ACL
	if err := json.Unmarshal(data, &acl); err != nil {
		return GetBucketAclOutput{}, fmt.Errorf("parse acl: %w", err)
	}

	for _, elem := range acl.Grantees {
		grantee := &Grt{
			XMLNS: "http://www.w3.org/2001/XMLSchema-instance",
			Type:  elem.Type,
		}
		if elem.Type == types.TypeGroup {
			grantee.URI = groupURI(elem.Access)
		} else {
			grantee.ID = elem.Access
		}

		grants = append(grants, Grant{
			Grantee:    grantee,
			Permission: elem.Permission,
		})
	}

	return GetBucketAclOutput{
		Owner: &types.Owner{
			ID: &acl.Owner,
		},
		AccessControlList: AccessControlList{
			Grants: grants,
		},
	}, nil
}

func UpdateACL(input *PutBucketAclInput, acl ACL, iam IAMService) ([]byte, error) {
	if input == nil {
		return nil, s3err.GetAPIError(s3err.ErrInvalidRequest)
	}

	defaultGrantees := []Grantee{
		{
			Permission: PermissionFullControl,
			Access:     acl.Owner,
			Type:       types.TypeCanonicalUser,
		},
	}

	// if the ACL is specified, set the ACL, else replace the grantees
	if input.ACL != "" {
		switch input.ACL {
		case types.BucketCannedACLPublicRead:
			defaultGrantees = append(defaultGrantees, Grantee{
				Permission: PermissionRead,
				Access:     allUsersGroup,
				Type:       types.TypeGroup,
			})
		case types.BucketCannedACLPublicReadWrite:
			defaultGrantees = append(defaultGrantees, []Grantee{
				{
					Permission: PermissionRead,
					Access:     allUsersGroup,
					Type:       types.TypeGroup,
				},
				{
					Permission: PermissionWrite,
					Access:     allUsersGroup,
					Type:       types.TypeGroup,
				},
			}...)
		}
	} else {
		// Grant headers and an AccessControlPolicy body replace the whole
		// ACL, as on AWS, so the owner gets no FULL_CONTROL grant unless the
		// request names it. Unlike AWS, the bucket owner keeps full access
		// to its bucket without that grant, as the ACL check always lets
		// the owner through. This is a deliberate divergence: on AWS the
		// owner gets 403 on HeadBucket, ListObjectsV2, PutObject,
		// DeleteObject and the like, but the gateway has no object ACLs,
		// so enforcing that would also block reads of existing objects,
		// which AWS allows.
		accs := []string{}

		if input.GrantRead != nil || input.GrantReadACP != nil || input.GrantFullControl != nil || input.GrantWrite != nil || input.GrantWriteACP != nil {
			fullControlList, readList, readACPList, writeList, writeACPList := []string{}, []string{}, []string{}, []string{}, []string{}
			headerGrantees := []Grantee{}

			if input.GrantFullControl != nil && *input.GrantFullControl != "" {
				fullControlList = splitUnique(*input.GrantFullControl, ",")
				for _, str := range fullControlList {
					headerGrantees = append(headerGrantees, Grantee{
						Access:     str,
						Permission: PermissionFullControl,
						Type:       types.TypeCanonicalUser,
					})
				}
			}
			if input.GrantRead != nil && *input.GrantRead != "" {
				readList = splitUnique(*input.GrantRead, ",")
				for _, str := range readList {
					headerGrantees = append(headerGrantees, Grantee{
						Access:     str,
						Permission: PermissionRead,
						Type:       types.TypeCanonicalUser,
					})
				}
			}
			if input.GrantReadACP != nil && *input.GrantReadACP != "" {
				readACPList = splitUnique(*input.GrantReadACP, ",")
				for _, str := range readACPList {
					headerGrantees = append(headerGrantees, Grantee{
						Access:     str,
						Permission: PermissionReadAcp,
						Type:       types.TypeCanonicalUser,
					})
				}
			}
			if input.GrantWrite != nil && *input.GrantWrite != "" {
				writeList = splitUnique(*input.GrantWrite, ",")
				for _, str := range writeList {
					headerGrantees = append(headerGrantees, Grantee{
						Access:     str,
						Permission: PermissionWrite,
						Type:       types.TypeCanonicalUser,
					})
				}
			}
			if input.GrantWriteACP != nil && *input.GrantWriteACP != "" {
				writeACPList = splitUnique(*input.GrantWriteACP, ",")
				for _, str := range writeACPList {
					headerGrantees = append(headerGrantees, Grantee{
						Access:     str,
						Permission: PermissionWriteAcp,
						Type:       types.TypeCanonicalUser,
					})
				}
			}

			accs = append(append(append(append(fullControlList, readList...), writeACPList...), readACPList...), writeList...)

			// Only CreateBucket gets here without a grant: it always passes
			// the grant headers, empty when none were sent, and then keeps
			// the owner's default grant. PutBucketAcl only gets here when at
			// least one header is set.
			if len(headerGrantees) > 0 {
				defaultGrantees = headerGrantees
			}
		} else {
			cache := make(map[string]bool)
			// an empty Grants list leaves the bucket with no grants
			bodyGrantees := []Grantee{}
			for _, grt := range input.AccessControlPolicy.AccessControlList.Grants {
				if grt.Grantee == nil || grt.Permission == "" {
					return nil, s3err.GetAPIError(s3err.ErrInvalidRequest)
				}

				// a group is stored by its own name and is not an account,
				// so it is not resolved below
				if grt.Grantee.Type == types.TypeGroup {
					access, err := groupAccess(grt.Grantee.URI)
					if err != nil {
						return nil, err
					}
					bodyGrantees = append(bodyGrantees, Grantee{
						Access:     access,
						Permission: grt.Permission,
						Type:       types.TypeGroup,
					})
					continue
				}

				access := grt.Grantee.ID
				if access == "" {
					return nil, s3err.GetAPIError(s3err.ErrInvalidRequest)
				}
				bodyGrantees = append(bodyGrantees, Grantee{
					Access:     access,
					Permission: grt.Permission,
					Type:       types.TypeCanonicalUser,
				})
				if _, ok := cache[access]; !ok {
					cache[access] = true
					accs = append(accs, access)
				}
			}
			defaultGrantees = bodyGrantees
		}

		// Check if the specified accounts exist
		accList, err := iam.ResolveAccounts(accs)
		if err != nil {
			return nil, err
		}
		if len(accList) > 0 {
			return nil, fmt.Errorf("accounts does not exist: %s", strings.Join(accList, ", "))
		}
	}

	acl.Grantees = defaultGrantees

	result, err := json.Marshal(acl)
	if err != nil {
		return nil, err
	}

	return result, nil
}

func splitUnique(s, divider string) []string {
	elements := strings.Split(s, divider)
	uniqueElements := make(map[string]bool)
	result := make([]string, 0, len(elements))

	for _, element := range elements {
		if _, ok := uniqueElements[element]; !ok {
			result = append(result, element)
			uniqueElements[element] = true
		}
	}

	return result
}

// aclActionPermissions maps every action an ACL grant can authorize to the
// permission that grants it. The gateway keeps no object ACLs, so the
// bucket's grants stand in for its objects' as well: READ also reads
// objects, and READ_ACP and WRITE_ACP also cover object ACLs. A grant
// authorizes nothing else. Bucket configuration, the bucket policy, tagging
// and object lock settings are the bucket owner's, or whoever a policy
// grants them to. s3:DeleteObjectVersion is left out because WRITE grants
// it to the bucket owner alone. READ reads an object but not its
// attributes, so neither s3:GetObjectAttributes nor
// s3:GetObjectVersionAttributes is here.
var aclActionPermissions = map[Action]Permission{
	ListBucketAction:                 PermissionRead,
	ListBucketVersionsAction:         PermissionRead,
	ListBucketMultipartUploadsAction: PermissionRead,
	GetObjectAction:                  PermissionRead,
	GetObjectVersionAction:           PermissionRead,
	PutObjectAction:                  PermissionWrite,
	DeleteObjectAction:               PermissionWrite,
	GetBucketAclAction:               PermissionReadAcp,
	GetObjectAclAction:               PermissionReadAcp,
	PutBucketAclAction:               PermissionWriteAcp,
	PutObjectAclAction:               PermissionWriteAcp,
}

// aclAllows reports whether acl lets access perform action. The bucket
// owner may perform any action on its own bucket, as an AWS account may.
// Any other grantee may perform only the actions its grants map to, and
// none at all while ACLs are disabled.
func aclAllows(acl ACL, access string, action Action, disableACL bool) bool {
	if access == acl.Owner {
		return true
	}
	if disableACL {
		return false
	}

	permission, ok := aclActionPermissions[action]
	if !ok {
		return false
	}

	grantee := Grantee{
		Access:     access,
		Permission: permission,
		Type:       types.TypeCanonicalUser,
	}
	granteeFullCtrl := Grantee{
		Access:     access,
		Permission: PermissionFullControl,
		Type:       types.TypeCanonicalUser,
	}
	granteeAllUsers := Grantee{
		Access:     allUsersGroup,
		Permission: permission,
		Type:       types.TypeGroup,
	}
	granteeAllUsersFullCtrl := Grantee{
		Access:     allUsersGroup,
		Permission: PermissionFullControl,
		Type:       types.TypeGroup,
	}

	return slices.ContainsFunc(acl.Grantees, func(grt Grantee) bool {
		return grt == grantee || grt == granteeFullCtrl ||
			grt == granteeAllUsers || grt == granteeAllUsersFullCtrl
	})
}

// Verifies if the bucket acl grants public access
func VerifyPublicBucketACL(ctx context.Context, be backend.Backend, bucket string, permission Permission) error {
	aclBytes, err := be.GetBucketAcl(ctx, &s3.GetBucketAclInput{
		Bucket: &bucket,
	})
	if err != nil {
		return err
	}

	acl, err := ParseACL(aclBytes)
	if err != nil {
		return err
	}

	if !acl.IsPublic(permission) {
		return errAccessDenied
	}

	return nil
}

// UpdateBucketACLOwner sets default ACL with new owner and removes
// any previous bucket policy that was in place
func UpdateBucketACLOwner(ctx context.Context, be backend.Backend, bucket, newOwner string) error {
	acl := ACL{
		Owner: newOwner,
		Grantees: []Grantee{
			{
				Permission: PermissionFullControl,
				Access:     newOwner,
				Type:       types.TypeCanonicalUser,
			},
		},
	}

	result, err := json.Marshal(acl)
	if err != nil {
		return fmt.Errorf("marshal ACL: %w", err)
	}

	err = be.PutBucketAcl(ctx, bucket, result)
	if err != nil {
		return err
	}

	return be.DeleteBucketPolicy(ctx, bucket)
}

// ValidateCannedACL validates bucket canned acl value
func ValidateCannedACL(acl types.BucketCannedACL) error {
	switch types.BucketCannedACL(acl) {
	case types.BucketCannedACLPrivate, types.BucketCannedACLPublicRead, types.BucketCannedACLPublicReadWrite, "":
		return nil
	default:
		debuglogger.Logf("invalid bucket canned acl: %v", acl)
		return s3err.GetInvalidArgumentErr(s3err.InvalidArgCannedAcl, string(acl))
	}
}
