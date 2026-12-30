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

package s3event

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/gofiber/fiber/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/versity/versitygw/auth"
	"github.com/versity/versitygw/s3api/utils"
)

// The layout is the one of the event S3 sends for the same upload.
func TestNewEvents_schema(t *testing.T) {
	events, resp := newTestEvents(t, eventSource{configId: ConfigurationIdNats}, "/bucket/dir/a+b", EventMeta{
		BucketOwner: "owner",
		EventName:   EventObjectCreatedPut,
		ObjectSize:  new(int64(12)),
		ObjectETag:  new(`"etag"`),
		VersionId:   new("v1"),
	})
	require.Len(t, events, 1)

	record := events[0].Records[0]
	eventTime, err := time.Parse("2006-01-02T15:04:05.000Z", record.EventTime)
	require.NoError(t, err)
	assert.WithinDuration(t, time.Now(), eventTime, time.Minute)
	assert.Regexp(t, regexp.MustCompile(`^[0-9A-F]{18}$`), record.S3.Object.Sequencer)

	got, err := json.Marshal(events[0])
	require.NoError(t, err)
	want := `{"Records":[{
		"eventVersion": "2.7",
		"eventSource": "aws:s3",
		"awsRegion": "us-west-2",
		"eventTime": "` + record.EventTime + `",
		"eventName": "ObjectCreated:Put",
		"userIdentity": {"principalId": "requester"},
		"requestParameters": {"sourceIPAddress": "0.0.0.0"},
		"responseElements": {
			"x-amz-request-id": "` + resp.Header.Get(utils.HeaderAmzRequestID) + `",
			"x-amz-id-2": "` + resp.Header.Get(utils.HeaderAmzID2) + `"
		},
		"s3": {
			"s3SchemaVersion": "1.0",
			"configurationId": "nats-global",
			"bucket": {
				"name": "bucket",
				"ownerIdentity": {"principalId": "owner"},
				"arn": "arn:aws:s3:::bucket"
			},
			"object": {
				"key": "dir/a%2Bb",
				"size": 12,
				"eTag": "etag",
				"versionId": "v1",
				"sequencer": "` + record.S3.Object.Sequencer + `"
			}
		}
	}]}`
	assert.JSONEq(t, want, string(got))
}

func TestNewEvents_objectKey(t *testing.T) {
	for key, want := range map[string]string{
		"red flower.jpg": "red+flower.jpg",
		"a/b//c":         "a/b//c",
		"a+b&c=d?e#f%20": "a%2Bb%26c%3Dd%3Fe%23f%2520",
		"~*(x)":          "%7E*%28x%29",
		"é/日本":           "%C3%A9/%E6%97%A5%E6%9C%AC",
	} {
		events, _ := newTestEvents(t, eventSource{}, "/bucket", EventMeta{EventName: EventObjectCreatedPost, ObjectKey: key})
		require.Len(t, events, 1)
		assert.Equal(t, want, events[0].Records[0].S3.Object.Key)
		assert.Equal(t, "arn:aws:s3:::bucket", events[0].Records[0].S3.Bucket.Arn)
	}
}

func TestNewEvents_deleteObjects(t *testing.T) {
	marker := types.DeletedObject{Key: new("marker"), DeleteMarker: new(true), DeleteMarkerVersionId: new("dm")}
	version := types.DeletedObject{Key: new("version"), VersionId: new("v1")}
	const (
		markerEvent  = "ObjectRemoved:DeleteMarkerCreated marker dm"
		versionEvent = "ObjectRemoved:Delete version v1"
	)

	tests := []struct {
		name   string
		filter EventFilter
		want   []string
	}{
		{"no filter", nil, []string{markerEvent, versionEvent}},
		{"wildcard", EventFilter{EventObjectRemoved: true}, []string{markerEvent, versionEvent}},
		{"one of the types", EventFilter{EventObjectRemovedDelete: true}, []string{versionEvent}},
		{"wildcard without one of the types", EventFilter{EventObjectRemoved: true, EventObjectRemovedDelete: false}, []string{markerEvent}},
		{"DeleteObjects on", EventFilter{EventObjectRemovedDeleteObjects: true}, []string{markerEvent, versionEvent}},
		{"DeleteObjects off", EventFilter{EventObjectRemoved: true, EventObjectRemovedDeleteObjects: false}, nil},
		{"other events", EventFilter{EventObjectCreated: true}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			events, _ := newTestEvents(t, eventSource{filter: tt.filter}, "/bucket", EventMeta{
				EventName:      EventObjectRemovedDeleteObjects,
				DeletedObjects: []types.DeletedObject{marker, version},
			})
			var got []string
			for _, event := range events {
				require.Len(t, event.Records, 1)
				record := event.Records[0]
				got = append(got, strings.Join([]string{record.EventName, record.S3.Object.Key, record.S3.Object.VersionId}, " "))
			}
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestDeleteEvent(t *testing.T) {
	tests := []struct {
		name    string
		obj     types.DeletedObject
		want    EventType
		version *string
	}{
		{"unversioned", types.DeletedObject{}, EventObjectRemovedDelete, nil},
		{"version", types.DeletedObject{VersionId: new("v1")}, EventObjectRemovedDelete, new("v1")},
		{
			"new delete marker",
			types.DeletedObject{DeleteMarker: new(true), DeleteMarkerVersionId: new("dm")},
			EventObjectRemovedDeleteMarkerCreated, new("dm"),
		},
		{
			"removed delete marker",
			types.DeletedObject{DeleteMarker: new(true), DeleteMarkerVersionId: new("dm"), VersionId: new("dm")},
			EventObjectRemovedDelete, new("dm"),
		},
		{
			"empty version ID",
			types.DeletedObject{DeleteMarker: new(true), DeleteMarkerVersionId: new("dm"), VersionId: new("")},
			EventObjectRemovedDeleteMarkerCreated, new("dm"),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			event, version := DeleteEvent(tt.obj)
			assert.Equal(t, tt.want, event)
			assert.Equal(t, tt.version, version)
		})
	}
}

func TestEventTime(t *testing.T) {
	date := time.Date(2026, 1, 2, 7, 4, 5, 678900000, time.FixedZone("", 4*3600))
	data, err := json.Marshal(EventTime(date))
	require.NoError(t, err)
	assert.Equal(t, `"2026-01-02T03:04:05.678Z"`, string(data))

	var got EventTime
	require.NoError(t, json.Unmarshal(data, &got))
	assert.True(t, time.Time(got).Equal(date.Truncate(time.Millisecond)))
}

func TestGenSequencer(t *testing.T) {
	const workers, perWorker = 8, 1000
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		seen = map[string]bool{}
	)
	for range workers {
		wg.Go(func() {
			last := ""
			for range perWorker {
				seq := genSequencer()
				mu.Lock()
				ordered, repeated := seq > last, seen[seq]
				seen[seq] = true
				mu.Unlock()
				if !ordered || repeated {
					t.Errorf("sequencer %v after %v, repeated: %v", seq, last, repeated)
					return
				}
				last = seq
			}
		})
	}
	wg.Wait()
	assert.Len(t, seen, workers*perWorker)
}

func TestGenerateTestEvent(t *testing.T) {
	data, err := generateTestEvent()
	require.NoError(t, err)
	var event map[string]string
	require.NoError(t, json.Unmarshal(data, &event))
	assert.Equal(t, "S3", event["Service"])
	assert.Equal(t, "s3:TestEvent", event["Event"])
	for _, field := range []string{"Time", "Bucket", "RequestId", "HostId"} {
		assert.NotEmpty(t, event[field], field)
	}
	assert.Len(t, event, 6)
}

func TestWebhook_reusesConnections(t *testing.T) {
	var connections atomic.Int32
	received := make(chan struct{})
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("a response the sender has no use for"))
		received <- struct{}{}
	}))
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connections.Add(1)
		}
	}
	srv.Start()
	defer srv.Close()

	go func() { <-received }()
	sender, err := InitWebhookEventSender(srv.URL, nil)
	require.NoError(t, err)
	webhook := sender.(*Webhook)
	for range 20 {
		done := make(chan struct{})
		go func() { webhook.send(EventSchema{}); close(done) }()
		<-received
		<-done
	}
	assert.LessOrEqual(t, connections.Load(), int32(2))
}

// newTestEvents returns the events source creates for a request to path, and
// the response of the request.
// The URL of a sender must not get into the output with its credentials.
func TestRedactURL(t *testing.T) {
	tests := []struct {
		url, want string
	}{
		{"http://user:secret@host/secret/path?token=secret#secret", "http://host"},
		{"https://host:8443", "https://host:8443"},
		{"https://[::1]:8443/secret", "https://[::1]:8443"},
		{"amqp://user:secret@rabbitmq:5672/vhost", "amqp://rabbitmq:5672"},
		{"amqp://user:secret,secret@rabbitmq:5672/", "amqp://rabbitmq:5672"},
		{"amqp://user:sec/ret@rabbitmq:5672/", "(invalid URL)"},
		{"nats://secrettoken@nats:4222", "nats://nats:4222"},
		{"localhost:9092", "localhost:9092"},
		{"127.0.0.1:9092", "127.0.0.1:9092"},
		{"user:secret@localhost:4222", "localhost:4222"},
	}
	for _, tt := range tests {
		assert.Equal(t, tt.want, redactURL(tt.url), tt.url)
	}
	assert.Equal(t, "nats://a:4222,b:4222", redactURLs("nats://user:secret@a:4222, user:secret@b:4222"))
}

func TestInitEventSender_hidesCredentials(t *testing.T) {
	// nothing listens on the port once the listener is closed
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := ln.Addr().String()
	ln.Close()

	tests := []struct {
		name string
		cfg  EventConfig
		// what the output and the error have to say
		output, err string
	}{
		{"webhook", EventConfig{WebhookURL: "http://user:secret@" + addr + "/secret?token=secret"}, "http://" + addr, "Post http://" + addr},
		{"webhook, invalid", EventConfig{WebhookURL: "http://user:sec/ret@" + addr}, "(invalid URL)", "invalid URL"},
		{"NATS", EventConfig{NatsURL: "nats://secret@" + addr, NatsTopic: "topic"}, "nats://" + addr, "no servers"},
		{"NATS, invalid", EventConfig{NatsURL: "nats://user:sec/ret@" + addr, NatsTopic: "topic"}, "(invalid URL)", "invalid URL"},
		{"RabbitMQ", EventConfig{RabbitmqURL: "amqp://user:secret@" + addr}, "amqp://" + addr, "refused"},
		{"RabbitMQ, invalid", EventConfig{RabbitmqURL: "amqp://user:sec/ret@" + addr}, "(invalid URL)", "invalid URL"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var sender S3EventSender
			var err error
			output := captureOutput(t, func() { sender, err = InitEventSender(&tt.cfg) })
			assert.Nil(t, sender)
			require.Error(t, err)
			assert.Contains(t, output, tt.output)
			assert.Contains(t, err.Error(), tt.err)
			assert.NotRegexp(t, "sec|ret@", output+err.Error())
		})
	}
}

func TestWebhook_hidesCredentials(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	sender, err := InitWebhookEventSender(srv.URL+"/secret?token=secret", nil)
	require.NoError(t, err)
	srv.Close()

	output := captureOutput(t, func() { sender.(*Webhook).send(EventSchema{}) })
	assert.Contains(t, output, "failed to send webhook event: Post "+srv.URL)
	assert.NotContains(t, output, "secret")
}

func TestInitEventSender_filterWarnings(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	path := filepath.Join(t.TempDir(), "filter.json")
	require.NoError(t, os.WriteFile(path, []byte(`{"s3:ObjectRemoved:Delete": true}`), 0o600))

	output := captureOutput(t, func() {
		_, err := InitEventSender(&EventConfig{WebhookURL: srv.URL, FilterConfigFilePath: path})
		require.NoError(t, err)
	})
	assert.Contains(t, output, "WARNING: event filter: s3:ObjectRemoved:Delete is enabled")
}

// captureOutput returns what fn writes to stdout and stderr.
func captureOutput(t *testing.T, fn func()) string {
	t.Helper()
	f, err := os.Create(filepath.Join(t.TempDir(), "output"))
	require.NoError(t, err)
	defer f.Close()

	stdout, stderr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = f, f
	defer func() { os.Stdout, os.Stderr = stdout, stderr }()
	fn()

	output, err := os.ReadFile(f.Name())
	require.NoError(t, err)
	return string(output)
}

func newTestEvents(t *testing.T, source eventSource, path string, meta EventMeta) ([]EventSchema, *http.Response) {
	t.Helper()
	var events []EventSchema
	app := fiber.New()
	app.All("/*", func(ctx fiber.Ctx) error {
		utils.ContextKeyAccount.Set(ctx, auth.Account{Access: "requester"})
		utils.ContextKeyRegion.Set(ctx, "us-west-2")
		utils.EnsureRequestIDs(ctx)
		events = source.newEvents(ctx, meta)
		return nil
	})
	resp, err := app.Test(httptest.NewRequest(http.MethodPut, path, nil))
	require.NoError(t, err)
	return events, resp
}
