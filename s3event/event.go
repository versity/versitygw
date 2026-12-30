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

package s3event

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/gofiber/fiber/v3"
	"github.com/versity/versitygw/auth"
	"github.com/versity/versitygw/s3api/utils"
)

type S3EventSender interface {
	// SendEvent sends the events of a request that succeeded.
	SendEvent(ctx fiber.Ctx, meta EventMeta)
	Close() error
}

// EventMeta describes a request that succeeded to the event senders. The
// pointer fields are nil when the event doesn't carry the value.
type EventMeta struct {
	BucketOwner string
	EventName   EventType
	// ObjectKey is set when the key is not the one in the request path,
	// as in a POST upload, which names it in its form.
	ObjectKey  string
	ObjectSize *int64
	ObjectETag *string
	VersionId  *string
	// DeletedObjects holds the objects a DeleteObjects request deleted. Each
	// of them has an event of its own.
	DeletedObjects  []types.DeletedObject
	MultipartUpload *EventMultipartUploadData
	ObjectRetention *EventObjectRetentionData
}

type EventSchema struct {
	Records []EventRecord
}

type EventRecord struct {
	EventVersion             string                    `json:"eventVersion"`
	EventSource              string                    `json:"eventSource"`
	AwsRegion                string                    `json:"awsRegion"`
	EventTime                string                    `json:"eventTime"`
	EventName                string                    `json:"eventName"`
	UserIdentity             EventUserIdentity         `json:"userIdentity"`
	RequestParameters        EventRequestParams        `json:"requestParameters"`
	ResponseElements         EventResponseElements     `json:"responseElements"`
	S3                       EventS3Data               `json:"s3"`
	MultipartUploadEventData *EventMultipartUploadData `json:"multipartUploadEventData,omitempty"`
	ObjectRetentionEventData *EventObjectRetentionData `json:"objectRetentionEventData,omitempty"`
}

type EventUserIdentity struct {
	PrincipalId string `json:"principalId"`
}

type EventRequestParams struct {
	SourceIPAddress string `json:"sourceIPAddress"`
}

type EventResponseElements struct {
	RequestId string `json:"x-amz-request-id"`
	HostId    string `json:"x-amz-id-2"`
}

type ConfigurationId string

// This field will be changed after implementing per bucket notifications
const (
	ConfigurationIdKafka    ConfigurationId = "kafka-global"
	ConfigurationIdNats     ConfigurationId = "nats-global"
	ConfigurationIdWebhook  ConfigurationId = "webhook-global"
	ConfigurationIdRabbitMQ ConfigurationId = "rabbitmq-global"
)

type EventS3Data struct {
	S3SchemaVersion string            `json:"s3SchemaVersion"`
	ConfigurationId ConfigurationId   `json:"configurationId"`
	Bucket          EventS3BucketData `json:"bucket"`
	Object          EventObjectData   `json:"object"`
}

type EventS3BucketData struct {
	Name          string            `json:"name"`
	OwnerIdentity EventUserIdentity `json:"ownerIdentity"`
	Arn           string            `json:"arn"`
}

// EventObjectData describes the object of an event. S3 leaves out the fields
// that don't apply to the event type, or to a bucket without versioning.
type EventObjectData struct {
	// Key is URL encoded: "red flower.jpg" is "red+flower.jpg".
	Key       string `json:"key"`
	Size      *int64 `json:"size,omitempty"`
	ETag      string `json:"eTag,omitempty"`
	VersionId string `json:"versionId,omitempty"`
	Sequencer string `json:"sequencer,omitempty"`
	// HasObjectAnnotation is only present, and then always, in
	// ObjectCreated:Copy events.
	HasObjectAnnotation *bool `json:"hasObjectAnnotation,omitempty"`
}

// EventMultipartUploadData is present in the MultipartUpload events and in
// ObjectCreated:CompleteMultipartUpload. The part fields are only present in
// PartUploaded and PartCopied.
type EventMultipartUploadData struct {
	UploadId   string `json:"uploadId"`
	PartNumber int32  `json:"partNumber,omitempty"`
	PartSize   *int64 `json:"partSize,omitempty"`
	PartETag   string `json:"partETag,omitempty"`
}

// EventObjectRetentionData is present in ObjectRetention:Put events.
type EventObjectRetentionData struct {
	Mode            types.ObjectLockRetentionMode `json:"mode"`
	RetainUntilDate EventTime                     `json:"retainUntilDate"`
}

// EventTime is a time in the format of the S3 events: UTC, to the millisecond.
type EventTime time.Time

func (t EventTime) String() string {
	return time.Time(t).UTC().Format("2006-01-02T15:04:05.000Z")
}

func (t EventTime) MarshalText() ([]byte, error) {
	return []byte(t.String()), nil
}

func (t *EventTime) UnmarshalText(text []byte) error {
	return (*time.Time)(t).UnmarshalText(text)
}

type EventConfig struct {
	KafkaURL             string
	KafkaTopic           string
	KafkaTopicKey        string
	NatsURL              string
	NatsTopic            string
	RabbitmqURL          string
	RabbitmqExchange     string
	RabbitmqRoutingKey   string
	WebhookURL           string
	FilterConfigFilePath string
}

func InitEventSender(cfg *EventConfig) (S3EventSender, error) {
	filter, err := parseEventFiltersFile(cfg.FilterConfigFilePath)
	if err != nil {
		return nil, fmt.Errorf("parse event filter config file %w", err)
	}
	var evSender S3EventSender
	switch {
	case cfg.WebhookURL != "":
		evSender, err = InitWebhookEventSender(cfg.WebhookURL, filter)
		fmt.Printf("initializing S3 Event Notifications with webhook URL %v\n", redactURL(cfg.WebhookURL))
	case cfg.KafkaURL != "":
		evSender, err = InitKafkaEventService(cfg.KafkaURL, cfg.KafkaTopic, cfg.KafkaTopicKey, filter)
		fmt.Printf("initializing S3 Event Notifications with kafka. URL: %v, topic: %v\n", redactURL(cfg.KafkaURL), cfg.KafkaTopic)
	case cfg.NatsURL != "":
		evSender, err = InitNatsEventService(cfg.NatsURL, cfg.NatsTopic, filter)
		fmt.Printf("initializing S3 Event Notifications with Nats. URL: %v, topic: %v\n", redactURLs(cfg.NatsURL), cfg.NatsTopic)
	case cfg.RabbitmqURL != "":
		evSender, err = InitRabbitmqEventService(cfg.RabbitmqURL, cfg.RabbitmqExchange, cfg.RabbitmqRoutingKey, filter)
		fmt.Printf("initializing S3 Event Notifications with RabbitMQ. URL: %v, exchange: %v, routing key: %v\n", redactURL(cfg.RabbitmqURL), cfg.RabbitmqExchange, cfg.RabbitmqRoutingKey)
	default:
		return nil, nil
	}
	if err != nil {
		return nil, redactURLError(err)
	}

	for _, warning := range filter.warnings() {
		fmt.Fprintf(os.Stderr, "WARNING: event filter: %v\n", warning)
	}

	return evSender, nil
}

// redactURL returns the scheme and host of a URL. All the rest can hold
// credentials: the password, a user name that is a token, the path and the
// query of a webhook.
func redactURL(rawURL string) string {
	if !strings.Contains(rawURL, "://") {
		rawURL = "//" + rawURL
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return "(invalid URL)"
	}
	u = &url.URL{Scheme: u.Scheme, Host: u.Host}
	return strings.TrimPrefix(u.String(), "//")
}

// redactURLs is redactURL for a comma separated list, as NATS takes it.
func redactURLs(rawURLs string) string {
	urls := strings.Split(rawURLs, ",")
	for i, rawURL := range urls {
		urls[i] = redactURL(strings.TrimSpace(rawURL))
	}
	return strings.Join(urls, ",")
}

// redactURLError returns err without the credentials of the URL it names.
func redactURLError(err error) error {
	urlErr, ok := errors.AsType[*url.Error](err)
	if !ok {
		return err
	}
	if urlErr.Op == "parse" {
		// the cause quotes the part of the URL that is not valid
		return errors.New("invalid URL (reserved characters in the user name and password must be percent-encoded)")
	}
	return fmt.Errorf("%v %v: %w", urlErr.Op, redactURL(urlErr.URL), urlErr.Err)
}

const (
	eventVersion = "2.7"
	// anonymousPrincipalId identifies the requester of an unsigned request.
	anonymousPrincipalId = "Anonymous"
	// deleteMarkerETag is the ETag of the empty object S3 reports a new
	// delete marker as.
	deleteMarkerETag = "d41d8cd98f00b204e9800998ecf8427e"
	// nullVersionId is the version ID of an object written while versioning
	// is not enabled. Events leave it out.
	nullVersionId = "null"
)

// eventSource creates the events of the requests. Every event sender embeds
// one.
type eventSource struct {
	filter   EventFilter
	configId ConfigurationId
}

func (s eventSource) enabled(event EventType) bool {
	return s.filter == nil || s.filter.Filter(event)
}

// newEvents returns the events of a request that the filter lets through. A
// request has one event, but DeleteObjects has one for each deleted object.
func (s eventSource) newEvents(ctx fiber.Ctx, meta EventMeta) []EventSchema {
	if meta.EventName != EventObjectRemovedDeleteObjects {
		if !s.enabled(meta.EventName) {
			return nil
		}
		return []EventSchema{s.newEvent(ctx, meta)}
	}

	// The filter of DeleteObjects requests, when there is one, decides for
	// all of their events. Otherwise the type of each event does.
	enabled, filtered := s.filter[EventObjectRemovedDeleteObjects]
	events := make([]EventSchema, 0, len(meta.DeletedObjects))
	for _, obj := range meta.DeletedObjects {
		if obj.Key == nil {
			continue
		}
		event := EventMeta{
			BucketOwner: meta.BucketOwner,
			ObjectKey:   *obj.Key,
		}
		event.EventName, event.VersionId = DeleteEvent(obj)
		if !filtered {
			enabled = s.enabled(event.EventName)
		}
		if enabled {
			events = append(events, s.newEvent(ctx, event))
		}
	}
	return events
}

// DeleteEvent returns the type of the event of a deleted object and the
// version ID it carries. Deleting an object without naming a version creates
// a delete marker in a bucket with versioning. Naming the version of a delete
// marker removes it like any other version.
func DeleteEvent(obj types.DeletedObject) (EventType, *string) {
	if obj.DeleteMarker != nil && *obj.DeleteMarker && (obj.VersionId == nil || *obj.VersionId == "") {
		return EventObjectRemovedDeleteMarkerCreated, obj.DeleteMarkerVersionId
	}
	return EventObjectRemovedDelete, obj.VersionId
}

// newEvent creates the event described by meta. The senders encode it after
// the request is done, when fiber has reused the buffers of the request, so
// the strings that may point into them are copied.
func (s eventSource) newEvent(ctx fiber.Ctx, meta EventMeta) EventSchema {
	bucket, key, _ := strings.Cut(strings.TrimPrefix(ctx.Path(), "/"), "/")
	if meta.ObjectKey != "" {
		key = meta.ObjectKey
	}

	acc, _ := utils.ContextKeyAccount.Get(ctx).(auth.Account)
	principalId := acc.Access
	if principalId == "" {
		principalId = anonymousPrincipalId
	}
	region, _ := utils.ContextKeyRegion.Get(ctx).(string)

	object := EventObjectData{
		Key:  strings.Clone(utils.URLEncodeString(key)),
		Size: meta.ObjectSize,
	}
	if meta.ObjectETag != nil {
		object.ETag = strings.Clone(strings.Trim(*meta.ObjectETag, `"`))
	}
	if meta.VersionId != nil && *meta.VersionId != nullVersionId {
		object.VersionId = strings.Clone(*meta.VersionId)
	}
	switch meta.EventName {
	case EventObjectCreatedCopy:
		object.HasObjectAnnotation = new(false)
	case EventObjectRemovedDeleteMarkerCreated:
		object.ETag = deleteMarkerETag
	}
	if meta.EventName.hasSequencer() {
		object.Sequencer = genSequencer()
	}

	upload := meta.MultipartUpload
	if upload != nil {
		upload = &EventMultipartUploadData{
			UploadId:   strings.Clone(upload.UploadId),
			PartNumber: upload.PartNumber,
			PartSize:   upload.PartSize,
			PartETag:   strings.Clone(strings.Trim(upload.PartETag, `"`)),
		}
	}

	return EventSchema{
		Records: []EventRecord{
			{
				EventVersion: eventVersion,
				EventSource:  "aws:s3",
				AwsRegion:    region,
				EventTime:    EventTime(time.Now()).String(),
				// the event types have an "s3:" prefix in the
				// configuration only
				EventName: strings.TrimPrefix(string(meta.EventName), "s3:"),
				UserIdentity: EventUserIdentity{
					PrincipalId: strings.Clone(principalId),
				},
				RequestParameters: EventRequestParams{
					SourceIPAddress: strings.Clone(utils.ClientIP(ctx)),
				},
				ResponseElements: EventResponseElements{
					RequestId: utils.RequestID(ctx),
					HostId:    utils.HostID(ctx),
				},
				S3: EventS3Data{
					S3SchemaVersion: "1.0",
					ConfigurationId: s.configId,
					Bucket: EventS3BucketData{
						Name: strings.Clone(bucket),
						OwnerIdentity: EventUserIdentity{
							PrincipalId: meta.BucketOwner,
						},
						Arn: "arn:aws:s3:::" + bucket,
					},
					Object: object,
				},
				MultipartUploadEventData: upload,
				ObjectRetentionEventData: meta.ObjectRetention,
			},
		},
	}
}

var lastSequencer atomic.Int64

// genSequencer returns a sequencer greater than the ones before it. It is
// taken from the clock, so that the order also holds after a restart and
// between the gateways that serve a bucket.
func genSequencer() string {
	for {
		last := lastSequencer.Load()
		next := max(time.Now().UnixNano(), last+1)
		if lastSequencer.CompareAndSwap(last, next) {
			return fmt.Sprintf("%018X", next)
		}
	}
}

func generateTestEvent() ([]byte, error) {
	msg := map[string]string{
		"Service":   "S3",
		"Event":     "s3:TestEvent",
		"Time":      EventTime(time.Now()).String(),
		"Bucket":    "Test-Bucket",
		"RequestId": utils.NewS3RequestID(),
		"HostId":    utils.NewS3HostID(),
	}

	return json.Marshal(msg)
}
