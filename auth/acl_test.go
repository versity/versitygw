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
	"encoding/xml"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/stretchr/testify/assert"
	"github.com/versity/versitygw/s3err"
)

// existingAccountsIAM resolves every access key id it is asked about, so
// UpdateACL accepts any grantee.
type existingAccountsIAM struct {
	IAMService
}

func (existingAccountsIAM) ResolveAccounts([]string) ([]string, error) {
	return nil, nil
}

// TestUpdateACL checks which grants end up in the bucket ACL. Grant headers
// and an AccessControlPolicy body replace the ACL, as on AWS, so the owner
// gets a FULL_CONTROL grant only from a canned ACL, from the default ACL of
// a bucket created without grants, or when the request names it.
func TestUpdateACL(t *testing.T) {
	empty := ""
	userGrantee := "user1"
	ownerGrantee := "owner"

	ownerFullControl := Grantee{
		Permission: PermissionFullControl,
		Access:     "owner",
		Type:       types.TypeCanonicalUser,
	}

	tests := []struct {
		name  string
		input *PutBucketAclInput
		want  []Grantee
	}{
		{
			name: "grant header",
			input: &PutBucketAclInput{
				GrantReadACP: &userGrantee,
			},
			want: []Grantee{
				{
					Permission: PermissionReadAcp,
					Access:     "user1",
					Type:       types.TypeCanonicalUser,
				},
			},
		},
		{
			name: "grant header naming the owner",
			input: &PutBucketAclInput{
				GrantFullControl: &ownerGrantee,
			},
			want: []Grantee{ownerFullControl},
		},
		{
			name: "grant headers naming the owner and another user",
			input: &PutBucketAclInput{
				GrantFullControl: &ownerGrantee,
				GrantRead:        &userGrantee,
			},
			want: []Grantee{
				ownerFullControl,
				{
					Permission: PermissionRead,
					Access:     "user1",
					Type:       types.TypeCanonicalUser,
				},
			},
		},
		{
			name: "same grantee in two grant headers",
			input: &PutBucketAclInput{
				GrantRead:     &userGrantee,
				GrantWriteACP: &userGrantee,
			},
			want: []Grantee{
				{
					Permission: PermissionRead,
					Access:     "user1",
					Type:       types.TypeCanonicalUser,
				},
				{
					Permission: PermissionWriteAcp,
					Access:     "user1",
					Type:       types.TypeCanonicalUser,
				},
			},
		},
		{
			name: "access control policy without the owner",
			input: &PutBucketAclInput{
				AccessControlPolicy: &AccessControlPolicy{
					Owner: &types.Owner{ID: &ownerGrantee},
					AccessControlList: AccessControlList{
						Grants: []Grant{
							{
								Grantee:    &Grt{ID: "user1", Type: types.TypeCanonicalUser},
								Permission: PermissionRead,
							},
							{
								Grantee:    &Grt{ID: "user2", Type: types.TypeCanonicalUser},
								Permission: PermissionWrite,
							},
						},
					},
				},
			},
			want: []Grantee{
				{
					Permission: PermissionRead,
					Access:     "user1",
					Type:       types.TypeCanonicalUser,
				},
				{
					Permission: PermissionWrite,
					Access:     "user2",
					Type:       types.TypeCanonicalUser,
				},
			},
		},
		{
			name: "access control policy with the AllUsers group",
			input: &PutBucketAclInput{
				AccessControlPolicy: &AccessControlPolicy{
					Owner: &types.Owner{ID: &ownerGrantee},
					AccessControlList: AccessControlList{
						Grants: []Grant{
							{
								Grantee:    &Grt{ID: "owner", Type: types.TypeCanonicalUser},
								Permission: PermissionFullControl,
							},
							{
								Grantee:    &Grt{URI: allUsersGroupURI, Type: types.TypeGroup},
								Permission: PermissionRead,
							},
						},
					},
				},
			},
			want: []Grantee{
				ownerFullControl,
				{
					Permission: PermissionRead,
					Access:     "all-users",
					Type:       types.TypeGroup,
				},
			},
		},
		{
			name: "access control policy with no grants",
			input: &PutBucketAclInput{
				AccessControlPolicy: &AccessControlPolicy{
					Owner: &types.Owner{ID: &ownerGrantee},
				},
			},
			want: []Grantee{},
		},
		{
			name: "create bucket without grants",
			input: &PutBucketAclInput{
				GrantFullControl:    &empty,
				GrantRead:           &empty,
				GrantReadACP:        &empty,
				GrantWrite:          &empty,
				GrantWriteACP:       &empty,
				AccessControlPolicy: &AccessControlPolicy{},
			},
			want: []Grantee{ownerFullControl},
		},
		{
			name: "canned acl",
			input: &PutBucketAclInput{
				ACL: types.BucketCannedACLPublicRead,
			},
			want: []Grantee{
				ownerFullControl,
				{
					Permission: PermissionRead,
					Access:     "all-users",
					Type:       types.TypeGroup,
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			aclJSON, err := UpdateACL(tt.input, ACL{Owner: "owner"}, existingAccountsIAM{})
			assert.NoError(t, err)

			acl, err := ParseACL(aclJSON)
			assert.NoError(t, err)
			assert.Equal(t, "owner", acl.Owner)
			assert.Equal(t, tt.want, acl.Grantees)
		})
	}
}

// resolveRecorderIAM resolves every access key id it is asked about and
// records them.
type resolveRecorderIAM struct {
	IAMService
	asked []string
}

func (r *resolveRecorderIAM) ResolveAccounts(ids []string) ([]string, error) {
	r.asked = append(r.asked, ids...)
	return nil, nil
}

// TestUpdateACLGroupGrantee checks the group grantees of an
// AccessControlPolicy body: AllUsers is stored as the all-users group and is
// not resolved as an account, the groups the gateway can't enforce are not
// implemented, and any other URI is invalid.
func TestUpdateACLGroupGrantee(t *testing.T) {
	owner := "owner"
	policy := func(uri string) *PutBucketAclInput {
		return &PutBucketAclInput{
			AccessControlPolicy: &AccessControlPolicy{
				Owner: &types.Owner{ID: &owner},
				AccessControlList: AccessControlList{
					Grants: []Grant{
						{
							Grantee:    &Grt{ID: "user1", Type: types.TypeCanonicalUser},
							Permission: PermissionRead,
						},
						{
							Grantee:    &Grt{URI: uri, Type: types.TypeGroup},
							Permission: PermissionRead,
						},
					},
				},
			},
		}
	}

	t.Run("AllUsers is not resolved as an account", func(t *testing.T) {
		iam := &resolveRecorderIAM{}
		_, err := UpdateACL(policy(allUsersGroupURI), ACL{Owner: owner}, iam)
		assert.NoError(t, err)
		assert.Equal(t, []string{"user1"}, iam.asked)
	})

	tests := []struct {
		name string
		uri  string
		err  error
	}{
		{
			name: "AuthenticatedUsers",
			uri:  "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
			err:  s3err.GetAPIError(s3err.ErrNotImplemented),
		},
		{
			name: "LogDelivery",
			uri:  "http://acs.amazonaws.com/groups/s3/LogDelivery",
			err:  s3err.GetAPIError(s3err.ErrNotImplemented),
		},
		{
			name: "unknown group",
			uri:  "http://acs.amazonaws.com/groups/global/Everyone",
			err:  s3err.GetInvalidArgumentErr(s3err.InvalidArgGroupURI, "http://acs.amazonaws.com/groups/global/Everyone"),
		},
		{
			name: "stored group name",
			uri:  "all-users",
			err:  s3err.GetInvalidArgumentErr(s3err.InvalidArgGroupURI, "all-users"),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := UpdateACL(policy(tt.uri), ACL{Owner: owner}, &resolveRecorderIAM{})
			assert.Equal(t, tt.err, err)
		})
	}
}

// TestAccessControlPolicyValidate checks request bodies against the answers
// S3 gave for them: the shape of each grantee, the group URI, and the order
// of the checks.
func TestAccessControlPolicyValidate(t *testing.T) {
	const (
		xsi       = `xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"`
		unknown   = "http://acs.amazonaws.com/groups/global/Everyone"
		ownerFull = `<Grant><Grantee ` + xsi + ` xsi:type="CanonicalUser"><ID>owner</ID></Grantee><Permission>FULL_CONTROL</Permission></Grant>`
	)
	grant := func(grantee, permission string) string {
		return "<Grant>" + grantee + "<Permission>" + permission + "</Permission></Grant>"
	}
	grantee := func(typ, children string) string {
		return `<Grantee ` + xsi + ` xsi:type="` + typ + `">` + children + `</Grantee>`
	}
	body := func(owner, grants string) string {
		return `<AccessControlPolicy xmlns="http://s3.amazonaws.com/doc/2006-03-01/">` + owner +
			`<AccessControlList>` + grants + `</AccessControlList></AccessControlPolicy>`
	}
	owner := func(id string) string { return "<Owner><ID>" + id + "</ID></Owner>" }

	malformed := s3err.GetAPIError(s3err.ErrMalformedACL)
	invalidURI := func(uri string) error { return s3err.GetInvalidArgumentErr(s3err.InvalidArgGroupURI, uri) }

	tests := []struct {
		name string
		body string
		err  error
		// the first grant after ownerFull, as parsed
		typ types.Type
		id  string
		uri string
	}{
		{
			name: "canonical user with a display name",
			body: body(owner("owner"), ownerFull+grant(grantee("CanonicalUser", "<ID>user1</ID><DisplayName>user1</DisplayName>"), "READ")),
			typ:  types.TypeCanonicalUser,
			id:   "user1",
		},
		{
			name: "AllUsers group",
			body: body(owner("owner"), ownerFull+grant(grantee("Group", "<URI>"+allUsersGroupURI+"</URI>"), "READ")),
			typ:  types.TypeGroup,
			uri:  allUsersGroupURI,
		},
		{
			name: "group type in lower case",
			body: body(owner("owner"), ownerFull+grant(grantee("group", "<URI>"+allUsersGroupURI+"</URI>"), "READ")),
			typ:  types.TypeGroup,
			uri:  allUsersGroupURI,
		},
		{
			name: "group type in upper case",
			body: body(owner("owner"), ownerFull+grant(grantee("GROUP", "<URI>"+allUsersGroupURI+"</URI>"), "READ")),
			err:  malformed,
		},
		{
			name: "canonical user type in lower case",
			body: body(owner("owner"), ownerFull+grant(grantee("canonicaluser", "<ID>user1</ID>"), "READ")),
			err:  malformed,
		},
		{
			name: "group named by an ID",
			body: body(owner("owner"), ownerFull+grant(grantee("Group", "<ID>all-users</ID>"), "READ")),
			err:  malformed,
		},
		{
			name: "group with an ID and a URI",
			body: body(owner("owner"), ownerFull+grant(grantee("Group", "<ID>owner</ID><URI>"+allUsersGroupURI+"</URI>"), "READ")),
			err:  malformed,
		},
		{
			name: "group with a display name",
			body: body(owner("owner"), ownerFull+grant(grantee("Group", "<URI>"+allUsersGroupURI+"</URI><DisplayName>x</DisplayName>"), "READ")),
			err:  malformed,
		},
		{
			name: "group with two URIs",
			body: body(owner("owner"), ownerFull+grant(grantee("Group", "<URI>"+allUsersGroupURI+"</URI><URI>"+allUsersGroupURI+"</URI>"), "READ")),
			err:  malformed,
		},
		{
			name: "group with no child",
			body: body(owner("owner"), ownerFull+grant(grantee("Group", ""), "READ")),
			err:  malformed,
		},
		{
			name: "canonical user named by a URI",
			body: body(owner("owner"), ownerFull+grant(grantee("CanonicalUser", "<URI>"+allUsersGroupURI+"</URI>"), "READ")),
			err:  malformed,
		},
		{
			name: "canonical user with an ID and a URI",
			body: body(owner("owner"), ownerFull+grant(grantee("CanonicalUser", "<ID>user1</ID><URI>"+allUsersGroupURI+"</URI>"), "READ")),
			err:  malformed,
		},
		{
			name: "grantee without a type",
			body: body(owner("owner"), ownerFull+grant("<Grantee><URI>"+allUsersGroupURI+"</URI></Grantee>", "READ")),
			err:  malformed,
		},
		{
			name: "grant without a grantee",
			body: body(owner("owner"), ownerFull+"<Grant><Permission>READ</Permission></Grant>"),
			err:  malformed,
		},
		{
			name: "unknown group URI",
			body: body(owner("owner"), ownerFull+grant(grantee("Group", "<URI>"+unknown+"</URI>"), "READ")),
			err:  invalidURI(unknown),
		},
		{
			name: "empty group URI",
			body: body(owner("owner"), ownerFull+grant(grantee("Group", "<URI></URI>"), "READ")),
			err:  invalidURI(""),
		},
		{
			name: "group URI in another case",
			body: body(owner("owner"), ownerFull+grant(grantee("Group", "<URI>http://acs.amazonaws.com/groups/global/allusers</URI>"), "READ")),
			err:  invalidURI("http://acs.amazonaws.com/groups/global/allusers"),
		},
		{
			name: "group URI with spaces around it",
			body: body(owner("owner"), ownerFull+grant(grantee("Group", "<URI> "+allUsersGroupURI+" </URI>"), "READ")),
			err:  invalidURI(" " + allUsersGroupURI + " "),
		},
		{
			name: "AuthenticatedUsers group",
			body: body(owner("owner"), ownerFull+grant(grantee("Group", "<URI>"+authenticatedUsersGroupURI+"</URI>"), "READ")),
			err:  s3err.GetAPIError(s3err.ErrNotImplemented),
		},
		{
			name: "LogDelivery group",
			body: body(owner("owner"), ownerFull+grant(grantee("Group", "<URI>"+logDeliveryGroupURI+"</URI>"), "WRITE")),
			err:  s3err.GetAPIError(s3err.ErrNotImplemented),
		},
		{
			name: "the first unknown URI is reported",
			body: body(owner("owner"), grant(grantee("Group", "<URI>"+unknown+"1</URI>"), "READ")+grant(grantee("Group", "<URI>"+unknown+"2</URI>"), "READ")),
			err:  invalidURI(unknown + "1"),
		},
		{
			name: "invalid permission before an unknown URI",
			body: body(owner("owner"), grant(grantee("Group", "<URI>"+unknown+"</URI>"), "BOGUS")),
			err:  malformed,
		},
		{
			name: "missing owner before an unknown URI",
			body: body("", grant(grantee("Group", "<URI>"+unknown+"</URI>"), "READ")),
			err:  malformed,
		},
		{
			name: "owner without an ID before an unknown URI",
			body: body("<Owner></Owner>", grant(grantee("Group", "<URI>"+unknown+"</URI>"), "READ")),
			err:  malformed,
		},
		{
			name: "unknown URI before an empty owner ID",
			body: body(owner(""), grant(grantee("Group", "<URI>"+unknown+"</URI>"), "READ")),
			err:  invalidURI(unknown),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var acp AccessControlPolicy
			assert.NoError(t, xml.Unmarshal([]byte(tt.body), &acp))

			err := acp.Validate()
			assert.Equal(t, tt.err, err)
			if tt.err != nil {
				return
			}

			got := acp.AccessControlList.Grants[1].Grantee
			assert.Equal(t, tt.typ, got.Type)
			assert.Equal(t, tt.id, got.ID)
			assert.Equal(t, tt.uri, got.URI)
		})
	}
}

// TestParseACLOutputGroupGrantee checks that GetBucketAcl shows a group
// grantee by its URI, and that the ACL it returns can be put back as a body
// unchanged.
func TestParseACLOutputGroupGrantee(t *testing.T) {
	aclJSON, err := UpdateACL(&PutBucketAclInput{ACL: types.BucketCannedACLPublicRead}, ACL{Owner: "owner"}, nil)
	assert.NoError(t, err)

	out, err := ParseACLOutput(aclJSON, "owner")
	assert.NoError(t, err)

	body, err := xml.Marshal(out)
	assert.NoError(t, err)
	assert.Contains(t, string(body), `<Grantee xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="Group"><URI>http://acs.amazonaws.com/groups/global/AllUsers</URI></Grantee>`)
	assert.Contains(t, string(body), `<Grantee xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="CanonicalUser"><ID>owner</ID></Grantee>`)
	assert.NotContains(t, string(body), "all-users")

	var acp AccessControlPolicy
	assert.NoError(t, xml.Unmarshal(body, &acp))
	assert.NoError(t, acp.Validate())

	roundTrip, err := UpdateACL(&PutBucketAclInput{AccessControlPolicy: &acp}, ACL{Owner: "owner"}, &resolveRecorderIAM{})
	assert.NoError(t, err)
	assert.JSONEq(t, string(aclJSON), string(roundTrip))
}

// TestAllUsersFullControl checks that a FULL_CONTROL grant to the AllUsers
// group grants every permission, to anonymous requests and to any account.
func TestAllUsersFullControl(t *testing.T) {
	fullControl := ACL{
		Owner: "owner",
		Grantees: []Grantee{
			{Access: "all-users", Permission: PermissionFullControl, Type: types.TypeGroup},
		},
	}
	readOnly := ACL{
		Owner: "owner",
		Grantees: []Grantee{
			{Access: "all-users", Permission: PermissionRead, Type: types.TypeGroup},
		},
	}

	for _, permission := range []Permission{PermissionRead, PermissionWrite, PermissionReadAcp, PermissionWriteAcp} {
		assert.True(t, fullControl.IsPublic(permission), permission)
	}
	for _, action := range []Action{ListBucketAction, GetObjectAction, PutObjectAction, DeleteObjectAction, GetBucketAclAction, PutBucketAclAction} {
		assert.True(t, aclAllows(fullControl, "user1", action, false), action)
	}
	assert.False(t, aclAllows(fullControl, "user1", PutBucketPolicyAction, false))
	assert.False(t, aclAllows(fullControl, "user1", GetObjectAction, true))

	assert.True(t, readOnly.IsPublic(PermissionRead))
	assert.False(t, readOnly.IsPublic(PermissionWrite))
	assert.True(t, aclAllows(readOnly, "user1", GetObjectAction, false))
	assert.False(t, aclAllows(readOnly, "user1", PutObjectAction, false))
}
