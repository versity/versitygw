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
	"context"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/segmentio/kafka-go"
)

type Kafka struct {
	eventSource
	key    string
	writer *kafka.Writer
}

func InitKafkaEventService(url, topic, key string, filter EventFilter) (S3EventSender, error) {
	if topic == "" {
		return nil, fmt.Errorf("kafka message topic should be specified")
	}

	w := kafka.NewWriter(kafka.WriterConfig{
		Brokers:      []string{url},
		Topic:        topic,
		Balancer:     &kafka.LeastBytes{},
		BatchTimeout: 5 * time.Millisecond,
	})

	msg, err := generateTestEvent()
	if err != nil {
		return nil, fmt.Errorf("kafka generate test event: %w", err)
	}

	message := kafka.Message{
		Key:   []byte(key),
		Value: msg,
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second*10)
	err = w.WriteMessages(ctx, message)
	cancel()
	if err != nil {
		return nil, err
	}

	return &Kafka{
		key:    key,
		writer: w,
		eventSource: eventSource{
			filter:   filter,
			configId: ConfigurationIdKafka,
		},
	}, nil
}

func (ks *Kafka) SendEvent(ctx fiber.Ctx, meta EventMeta) {
	// Events aren't sent in the correct order
	for _, event := range ks.newEvents(ctx, meta) {
		go ks.send(event)
	}
}

func (ks *Kafka) Close() error {
	return ks.writer.Close()
}

func (ks *Kafka) send(event EventSchema) {
	eventBytes, err := json.Marshal(event)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to parse event data: %v\n", err.Error())
		return
	}

	message := kafka.Message{
		Key:   []byte(ks.key),
		Value: eventBytes,
	}

	ctx := context.Background()
	err = ks.writer.WriteMessages(ctx, message)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to send kafka event: %v\n", err.Error())
	}
}
