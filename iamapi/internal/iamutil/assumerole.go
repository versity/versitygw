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

package iamutil

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/versity/versitygw/debuglogger"
	"github.com/versity/versitygw/iamapi/iamerr"
	"github.com/versity/versitygw/iamapi/types"
	"github.com/versity/versitygw/internal/sessiontoken"
)

const (
	MinExternalIDLen = 2
	MaxExternalIDLen = 1224

	// MaxChainedDurationSeconds caps the session a role session may request
	// when it assumes another role, whatever that role's own
	// MaxSessionDuration allows.
	MaxChainedDurationSeconds = 3600

	// arnFieldCount is the number of colon-separated fields in an ARN:
	// arn:partition:service:region:account:resource.
	arnFieldCount = 6
)

var externalIDPattern = regexp.MustCompile(`^[\w+=,.@:/-]*$`)

// ValidateExternalID checks AssumeRole's ExternalId against STS's length and
// charset constraints.
func ValidateExternalID(externalID string) error {
	if len(externalID) < MinExternalIDLen {
		debuglogger.Logf("ExternalId too short: length=%d", len(externalID))
		return iamerr.ValueTooShort("externalId", MinExternalIDLen)
	}
	if len(externalID) > MaxExternalIDLen {
		debuglogger.Logf("ExternalId too long: length=%d", len(externalID))
		return iamerr.ValueTooLong("externalId", MaxExternalIDLen)
	}
	if !externalIDPattern.MatchString(externalID) {
		debuglogger.Logf("invalid ExternalId characters")
		return iamerr.InvalidExternalID(externalID)
	}
	return nil
}

// IsArnShaped reports whether value has an ARN's outline: the "arn" prefix
// and all six colon-separated fields. Whether it names anything is a
// separate question.
func IsArnShaped(value string) bool {
	fields := strings.SplitN(value, ":", arnFieldCount)
	return len(fields) == arnFieldCount && fields[0] == "arn"
}

// NewSession builds a session of role with freshly generated credentials,
// issued at now and valid for durationSeconds from then. The session has no
// session token yet and cannot be resolved: IssueSession gives it one.
//
// now is the moment the session is minted, so a caller takes it once every
// check that could still refuse the request has passed. Taking it when the
// request arrived instead would date the session before a revocation cutoff
// (see condition.TokenIssueTimeKey) that fell while the request was being
// checked, and the session would be refused although it was issued after
// the cutoff.
//
// The issue time is rounded down to the second, as AWS rounds it, and the
// expiration is counted from that second, so the issue time always equals
// Expiration minus durationSeconds. As on AWS, a cutoff with a fraction of a
// second therefore also refuses the sessions issued later in that second,
// while a cutoff on a whole second splits sessions exactly at the instant it
// names.
func NewSession(role *types.Role, roleSessionName, sessionPolicy string, now time.Time, durationSeconds int32) (types.Session, error) {
	issued := now.UTC().Truncate(time.Second)

	accessKeyID, err := GenerateTempAccessKeyID()
	if err != nil {
		return types.Session{}, err
	}
	secretAccessKey, err := GenerateSecretAccessKey()
	if err != nil {
		return types.Session{}, err
	}

	return types.Session{
		AccessKeyId:     accessKeyID,
		SecretAccessKey: secretAccessKey,
		RoleArn:         role.Arn,
		RoleName:        role.RoleName,
		RoleID:          role.RoleID,
		RoleSessionName: roleSessionName,
		CreateDate:      issued,
		Expiration:      issued.Add(time.Duration(durationSeconds) * time.Second),
		Policy:          sessionPolicy,
	}, nil
}

// SessionCreator stores a session for IdentityStore.GetSession to return.
// storage.Storer satisfies it.
type SessionCreator interface {
	CreateSession(ctx context.Context, session types.Session) (*types.Session, error)
}

// IssueSession gives session its session token, at least minTokenSize
// characters long, and returns the session with it. From then on
// ResolveSessionByToken resolves the session, in one of two ways.
//
// A stored session, the default, gets a random token and is written to
// store, where it is looked up by its access key.
//
// A stateless session is sealed into its token with the first of keys (see
// sessiontoken) and nothing is written anywhere: the token is all that is
// needed to resolve it, on any instance of the service that holds the key.
// With no record there is nothing to count, so the cap a store puts on a
// role's stored sessions does not apply.
//
// Which kind a session is does not show in how it is used, and the service
// resolves both kinds at once whichever kind it is issuing, so switching
// stateless on or off leaves the sessions already issued working.
//
// A stateless session too large for a session token is refused with STS's
// PackedPolicyTooLarge, as STS refuses one. Only a session minted from a web
// identity token can be: its token's subject has no bound, and everything
// else a session carries fits even at its largest.
func IssueSession(ctx context.Context, store SessionCreator, keys *sessiontoken.Keyring, stateless bool, session types.Session, minTokenSize int32) (types.Session, error) {
	if stateless {
		if keys == nil {
			return types.Session{}, errors.New("iamapi: stateless sessions are enabled with no session token keys")
		}
		token, err := keys.Seal(session, int(minTokenSize))
		if err != nil {
			var tooLarge *sessiontoken.TooLargeError
			if errors.As(err, &tooLarge) {
				debuglogger.Logf("session of role %q does not fit in a session token: %v", session.RoleName, err)
				return types.Session{}, iamerr.PackedPolicyTooLarge(tooLarge.Size, MaxSessionTokenSize)
			}
			debuglogger.Logf("failed to seal the session token of access key %q: %v", session.AccessKeyId, err)
			return types.Session{}, err
		}
		session.SessionToken = token
		return session, nil
	}

	token, err := GenerateSessionToken(minTokenSize)
	if err != nil {
		return types.Session{}, err
	}
	session.SessionToken = token
	if _, err := store.CreateSession(ctx, session); err != nil {
		debuglogger.Logf("failed to store the session of access key %q: %v", session.AccessKeyId, err)
		return types.Session{}, err
	}
	return session, nil
}

// SessionCredentials returns the credentials of session in the shape the
// AssumeRole and AssumeRoleWithWebIdentity responses carry.
func SessionCredentials(session types.Session) types.Credentials {
	return types.Credentials{
		AccessKeyId:     session.AccessKeyId,
		SecretAccessKey: session.SecretAccessKey,
		SessionToken:    session.SessionToken,
		Expiration:      session.Expiration,
	}
}
