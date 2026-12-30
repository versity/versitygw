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
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/gofiber/fiber/v3"
)

type Webhook struct {
	eventSource
	url    string
	client *http.Client
}

func InitWebhookEventSender(url string, filter EventFilter) (S3EventSender, error) {
	if url == "" {
		return nil, fmt.Errorf("webhook url should be specified")
	}

	client := &http.Client{
		Timeout: time.Second * 1,
	}

	testEv, err := generateTestEvent()
	if err != nil {
		return nil, fmt.Errorf("webhook generate test event: %w", err)
	}

	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(testEv))
	if err != nil {
		return nil, fmt.Errorf("create webhook http request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")

	resp, err := client.Do(req)
	if err != nil {
		if err, ok := err.(net.Error); ok && !err.Timeout() {
			return nil, fmt.Errorf("send webhook test event: %w", err)
		}
	} else {
		closeWebhookResponse(resp)
	}

	return &Webhook{
		client: &http.Client{
			Timeout: 3 * time.Second,
		},
		url: url,
		eventSource: eventSource{
			filter:   filter,
			configId: ConfigurationIdWebhook,
		},
	}, nil
}

func (w *Webhook) SendEvent(ctx fiber.Ctx, meta EventMeta) {
	// Events aren't sent in the correct order
	for _, event := range w.newEvents(ctx, meta) {
		go w.send(event)
	}
}

func (w *Webhook) Close() error {
	return nil
}

func (w *Webhook) send(event EventSchema) {
	eventBytes, err := json.Marshal(event)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to parse event data: %v\n", err.Error())
		return
	}

	req, err := http.NewRequest(http.MethodPost, w.url, bytes.NewReader(eventBytes))
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to create webhook event request: %v\n", redactURLError(err))
		return
	}

	req.Header.Set("Content-Type", "application/json; charset=utf-8")

	resp, err := w.client.Do(req)
	if err != nil {
		if err, ok := err.(net.Error); ok && !err.Timeout() {
			fmt.Fprintf(os.Stderr, "failed to send webhook event: %v\n", redactURLError(err))
		}
		return
	}
	closeWebhookResponse(resp)
}

// closeWebhookResponse reads what is left of a short response before closing
// it, so that its connection is reused for the next event.
func closeWebhookResponse(resp *http.Response) {
	_, _ = io.CopyN(io.Discard, resp.Body, 64*1024)
	resp.Body.Close()
}
