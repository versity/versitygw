package s3event

import (
	"strings"
	"testing"
)

func TestFilterWildcardCreated(t *testing.T) {
	filterString := `{"s3:ObjectCreated:*": true}`
	strReader := strings.NewReader(filterString)

	ef, err := parseEventFilters(strReader)
	if err != nil {
		t.Fatalf("failed to parse event filter: %v", err)
	}

	created := []string{
		"s3:ObjectCreated:Put",
		"s3:ObjectCreated:Post",
		"s3:ObjectCreated:Copy",
		"s3:ObjectCreated:CompleteMultipartUpload",
	}

	for _, event := range created {
		allowed := ef.Filter(EventType(event))
		if !allowed {
			t.Errorf("expected event to be allowed: %s", event)
		}
	}
}

func TestFilterWildcardRemoved(t *testing.T) {
	filterString := `{"s3:ObjectRemoved:*": true}`
	strReader := strings.NewReader(filterString)

	ef, err := parseEventFilters(strReader)
	if err != nil {
		t.Fatalf("failed to parse event filter: %v", err)
	}

	removed := []string{
		"s3:ObjectRemoved:Delete",
		"s3:ObjectRemoved:DeleteObjects",
	}

	for _, event := range removed {
		allowed := ef.Filter(EventType(event))
		if !allowed {
			t.Errorf("expected event to be allowed: %s", event)
		}
	}
}

func TestFilterEventTypes(t *testing.T) {
	tests := []struct {
		filter string
		event  EventType
		want   bool
	}{
		{`{"s3:MultipartUpload:*": true}`, EventMultipartUploadPartUploaded, true},
		{`{"s3:MultipartUpload:*": true}`, EventMultipartUploadPartCopied, true},
		{`{"s3:MultipartUpload:*": true}`, EventMultipartUploadAborted, true},
		{`{"s3:MultipartUpload:*": true}`, EventCompleteMultipartUpload, false},
		{`{"s3:MultipartUpload:*": true, "s3:MultipartUpload:Aborted": false}`, EventMultipartUploadAborted, false},
		{`{"s3:ObjectRemoved:*": true}`, EventObjectRemovedDeleteMarkerCreated, true},
		{`{"s3:ObjectRemoved:Delete": true}`, EventObjectRemovedDeleteMarkerCreated, false},
		{`{"s3:ObjectRetention:Put": true}`, EventObjectRetentionPut, true},
		{`{"s3:ObjectRestore:*": true}`, EventObjectRestorePost, true},
		{`{}`, EventObjectCreatedPut, false},
	}
	for _, tt := range tests {
		filter, err := parseEventFilters(strings.NewReader(tt.filter))
		if err != nil {
			t.Fatalf("%v: %v", tt.filter, err)
		}
		if got := filter.Filter(tt.event); got != tt.want {
			t.Errorf("filter %v, event %v: expected %v, got %v", tt.filter, tt.event, tt.want, got)
		}
	}
}

func TestParseEventFilters(t *testing.T) {
	tests := []struct {
		name   string
		filter string
		valid  bool
	}{
		{
			// what the gateway generated before it had the types S3 added later
			name: "types of the first version",
			filter: `{
				"s3:ObjectAcl:Put": true,
				"s3:ObjectCreated:*": true,
				"s3:ObjectCreated:CompleteMultipartUpload": true,
				"s3:ObjectCreated:Copy": true,
				"s3:ObjectCreated:Post": true,
				"s3:ObjectCreated:Put": true,
				"s3:ObjectRemoved:*": true,
				"s3:ObjectRemoved:Delete": true,
				"s3:ObjectRemoved:DeleteObjects": true,
				"s3:ObjectRestore:*": true,
				"s3:ObjectRestore:Completed": true,
				"s3:ObjectRestore:Post": true,
				"s3:ObjectTagging:*": true,
				"s3:ObjectTagging:Delete": true,
				"s3:ObjectTagging:Put": true
			}`,
			valid: true,
		},
		{"unknown type", `{"s3:ObjectAccessed:Get": true}`, false},
		{"no prefix", `{"ObjectCreated:Put": true}`, false},
		{"not JSON", `s3:ObjectCreated:Put`, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := parseEventFilters(strings.NewReader(tt.filter)); (err == nil) != tt.valid {
				t.Errorf("expected valid: %v, got error %v", tt.valid, err)
			}
		})
	}
}

func TestFilterWarnings(t *testing.T) {
	const deleteRule, restoreRule = "s3:ObjectRemoved:Delete is", "s3:ObjectRestore:Completed is"
	tests := []struct {
		filter string
		want   []string
	}{
		{`{"s3:ObjectRemoved:Delete": true, "s3:ObjectRestore:Completed": true}`, []string{deleteRule, restoreRule}},
		{`{"s3:ObjectRemoved:Delete": true, "s3:ObjectRemoved:*": false}`, []string{deleteRule}},
		{`{"s3:ObjectRestore:Completed": true, "s3:ObjectRestore:Post": false}`, []string{restoreRule}},
		// the new types are enabled too, or left out on purpose
		{`{"s3:ObjectRemoved:Delete": true, "s3:ObjectRemoved:*": true}`, nil},
		{`{"s3:ObjectRemoved:Delete": true, "s3:ObjectRemoved:DeleteMarkerCreated": false}`, nil},
		{`{"s3:ObjectRestore:Completed": true, "s3:ObjectRestore:*": true}`, nil},
		// nothing was enabled before either
		{`{"s3:ObjectRemoved:Delete": false, "s3:ObjectRestore:Completed": false}`, nil},
		{`{"s3:ObjectCreated:*": true}`, nil},
	}
	for _, tt := range tests {
		filter, err := parseEventFilters(strings.NewReader(tt.filter))
		if err != nil {
			t.Fatalf("%v: %v", tt.filter, err)
		}
		got := filter.warnings()
		if len(got) != len(tt.want) {
			t.Errorf("filter %v: expected %v warnings, got %q", tt.filter, len(tt.want), got)
			continue
		}
		for i, want := range tt.want {
			if !strings.HasPrefix(got[i], want) {
				t.Errorf("filter %v: expected a warning that starts with %q, got %q", tt.filter, want, got[i])
			}
		}
	}
}
