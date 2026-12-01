package main

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	fdk "github.com/CrowdStrike/foundry-fn-go"
	"github.com/crowdstrike/gofalcon/falcon/client"
	"github.com/crowdstrike/gofalcon/falcon/client/api_integrations"
	"github.com/crowdstrike/gofalcon/falcon/client/custom_storage"
	"github.com/crowdstrike/gofalcon/falcon/client/ngsiem"
	"github.com/go-openapi/runtime"
)

func TestNormalizeIOCType(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"ip", "ip"},
		{"domain", "domain"},
		{"url", "url"},
		{"email", "email"},
		{"hash_md5", "hash_md5"},
		{"hash_sha1", "hash_sha1"},
		{"hash_sha256", "hash_sha256"},
		{"mal_ip", "ip"},
		{"c2_ip", "ip"},
		{"apt_ip", "ip"},
		{"mal_domain", "domain"},
		{"c2_domain", "domain"},
		{"apt_domain", "domain"},
		{"mal_url", "url"},
		{"apt_url", "url"},
		{"apt_email", "email"},
		{"mal_email", "email"},
		{"compromised_email", "email"},
		{"apt_md5", "hash_md5"},
		{"mal_md5", "hash_md5"},
		{"apt_sha1", "hash_sha1"},
		{"mal_sha1", "hash_sha1"},
		{"apt_sha256", "hash_sha256"},
		{"mal_sha256", "hash_sha256"},
		{"unknown_type", ""},
		{"", ""},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			result := normalizeIOCType(tt.input)
			if result != tt.expected {
				t.Errorf("normalizeIOCType(%q) = %q, expected %q", tt.input, result, tt.expected)
			}
		})
	}
}

func TestGetPrimaryValue(t *testing.T) {
	ioc := IOC{
		IP:    "1.2.3.4",
		Value: "evil.com",
	}

	tests := []struct {
		field    string
		expected string
	}{
		{"ip", "1.2.3.4"},
		{"value", "evil.com"},
		{"unknown", ""},
	}

	for _, tt := range tests {
		t.Run(tt.field, func(t *testing.T) {
			result := getPrimaryValue(ioc, tt.field)
			if result != tt.expected {
				t.Errorf("getPrimaryValue(ioc, %q) = %q, expected %q", tt.field, result, tt.expected)
			}
		})
	}
}

func TestExtractTags(t *testing.T) {
	tests := []struct {
		name     string
		tags     []map[string]string
		expected string
	}{
		{
			name:     "empty tags",
			tags:     nil,
			expected: "",
		},
		{
			name:     "single tag",
			tags:     []map[string]string{{"name": "malware"}},
			expected: "malware",
		},
		{
			name:     "multiple tags",
			tags:     []map[string]string{{"name": "botnet"}, {"name": "c2"}},
			expected: "botnet,c2",
		},
		{
			name:     "tags with empty names",
			tags:     []map[string]string{{"name": "valid"}, {"name": ""}, {"other": "field"}},
			expected: "valid",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := extractTags(tt.tags)
			if result != tt.expected {
				t.Errorf("extractTags() = %q, expected %q", result, tt.expected)
			}
		})
	}
}

func TestToString(t *testing.T) {
	tests := []struct {
		name     string
		input    interface{}
		expected string
	}{
		{"nil", nil, ""},
		{"string", "hello", "hello"},
		{"int", 42, "42"},
		{"int64", int64(123456789), "123456789"},
		{"float64", 3.14, "3.14"},
		{"float64 whole", float64(90), "90"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := toString(tt.input)
			if result != tt.expected {
				t.Errorf("toString(%v) = %q, expected %q", tt.input, result, tt.expected)
			}
		})
	}
}

func TestProcessIOCsToCSV_IPType(t *testing.T) {
	logger := slog.Default()
	tempDir := t.TempDir()

	iocs := []IOC{
		{
			IType:        "ip",
			IP:           "1.2.3.4",
			Confidence:   90,
			ThreatType:   "c2",
			Source:       "test",
			Tags:         []map[string]string{{"name": "botnet"}, {"name": "c2"}},
			ExpirationTs: "2024-12-31",
		},
	}

	existingFiles := make(map[string]bool)

	csvFiles, stats, err := processIOCsToCSV(iocs, tempDir, existingFiles, logger)
	if err != nil {
		t.Fatalf("processIOCsToCSV failed: %v", err)
	}

	if len(csvFiles) != 1 {
		t.Errorf("Expected 1 CSV file, got %d", len(csvFiles))
	}

	if stats.TotalNewIOCs != 1 {
		t.Errorf("Expected TotalNewIOCs=1, got %d", stats.TotalNewIOCs)
	}

	if stats.FilesWithNewData != 1 {
		t.Errorf("Expected FilesWithNewData=1, got %d", stats.FilesWithNewData)
	}

	// Verify file contents
	content, err := os.ReadFile(csvFiles[0])
	if err != nil {
		t.Fatalf("Failed to read CSV file: %v", err)
	}

	contentStr := string(content)
	if !strings.Contains(contentStr, "destination.ip") {
		t.Error("CSV missing header column 'destination.ip'")
	}
	if !strings.Contains(contentStr, "1.2.3.4") {
		t.Error("CSV missing IP value '1.2.3.4'")
	}
	if !strings.Contains(contentStr, "botnet,c2") {
		t.Error("CSV missing tags 'botnet,c2'")
	}
}

func TestProcessIOCsToCSV_DomainType(t *testing.T) {
	logger := slog.Default()
	tempDir := t.TempDir()

	iocs := []IOC{
		{
			IType:        "domain",
			Value:        "evil.com",
			Confidence:   85,
			ThreatType:   "phishing",
			Source:       "test",
			Tags:         nil,
			ExpirationTs: "",
		},
	}

	existingFiles := make(map[string]bool)

	csvFiles, _, err := processIOCsToCSV(iocs, tempDir, existingFiles, logger)
	if err != nil {
		t.Fatalf("processIOCsToCSV failed: %v", err)
	}

	if len(csvFiles) != 1 {
		t.Errorf("Expected 1 CSV file, got %d", len(csvFiles))
	}

	filename := filepath.Base(csvFiles[0])
	if filename != "anomali_threatstream_domain.csv" {
		t.Errorf("Expected filename 'anomali_threatstream_domain.csv', got %q", filename)
	}

	// Verify file contents
	content, err := os.ReadFile(csvFiles[0])
	if err != nil {
		t.Fatalf("Failed to read CSV file: %v", err)
	}

	contentStr := string(content)
	if !strings.Contains(contentStr, "dns.domain.name") {
		t.Error("CSV missing header column 'dns.domain.name'")
	}
	if !strings.Contains(contentStr, "evil.com") {
		t.Error("CSV missing domain value 'evil.com'")
	}
}

func TestProcessIOCsToCSV_WithExistingFile(t *testing.T) {
	logger := slog.Default()
	tempDir := t.TempDir()

	// Mark that an existing file exists on NGSIEM (server-side dedup will handle merge)
	existingFilePaths := map[string]bool{
		"anomali_threatstream_ip.csv": true,
	}

	// New IOCs - these will be written as new rows for server-side dedup
	iocs := []IOC{
		{
			IType:        "ip",
			IP:           "1.2.3.4",
			Confidence:   90,
			ThreatType:   "c2",
			Source:       "test",
			Tags:         []map[string]string{{"name": "updated"}},
			ExpirationTs: "2024-12-31",
		},
		{
			IType:        "ip",
			IP:           "9.10.11.12",
			Confidence:   80,
			ThreatType:   "malware",
			Source:       "test",
			Tags:         nil,
			ExpirationTs: "",
		},
	}

	csvFiles, stats, err := processIOCsToCSV(iocs, tempDir, existingFilePaths, logger)
	if err != nil {
		t.Fatalf("processIOCsToCSV failed: %v", err)
	}

	if len(csvFiles) != 1 {
		t.Errorf("Expected 1 CSV file, got %d", len(csvFiles))
	}

	// Verify file contents - should only contain new rows (server-side handles merge)
	content, err := os.ReadFile(csvFiles[0])
	if err != nil {
		t.Fatalf("Failed to read CSV file: %v", err)
	}

	contentStr := string(content)

	// Should contain the new IOCs
	if !strings.Contains(contentStr, "1.2.3.4") {
		t.Error("CSV missing IP '1.2.3.4'")
	}
	if !strings.Contains(contentStr, "90") {
		t.Error("CSV should have confidence '90'")
	}

	// Should contain new 9.10.11.12
	if !strings.Contains(contentStr, "9.10.11.12") {
		t.Error("CSV missing new IP '9.10.11.12'")
	}

	// Stats should reflect new IOCs only
	if stats.FilesWithNewData != 1 {
		t.Errorf("Expected FilesWithNewData=1, got %d", stats.FilesWithNewData)
	}
}

func TestProcessIOCsToCSV_UnknownType(t *testing.T) {
	logger := slog.Default()
	tempDir := t.TempDir()

	iocs := []IOC{
		{
			IType:      "unknown_type",
			Value:      "something",
			Confidence: 50,
		},
	}

	existingFiles := make(map[string]bool)

	csvFiles, _, err := processIOCsToCSV(iocs, tempDir, existingFiles, logger)
	if err != nil {
		t.Fatalf("processIOCsToCSV failed: %v", err)
	}

	// Should not create any files for unknown types
	if len(csvFiles) != 0 {
		t.Errorf("Expected 0 CSV files for unknown type, got %d", len(csvFiles))
	}
}

func TestProcessIOCsToCSV_CompromisedEmail(t *testing.T) {
	logger := slog.Default()
	tempDir := t.TempDir()

	iocs := []IOC{
		{
			IType:      "compromised_email",
			Value:      "victim@example.com",
			Confidence: 80,
			ThreatType: "compromised",
			Source:     "anomali",
		},
	}

	existingFiles := make(map[string]bool)

	csvFiles, stats, err := processIOCsToCSV(iocs, tempDir, existingFiles, logger)
	if err != nil {
		t.Fatalf("processIOCsToCSV failed: %v", err)
	}

	if len(csvFiles) != 1 {
		t.Fatalf("Expected 1 CSV file, got %d", len(csvFiles))
	}

	if !strings.HasSuffix(csvFiles[0], "anomali_threatstream_email.csv") {
		t.Errorf("Expected email CSV file, got %s", csvFiles[0])
	}

	content, err := os.ReadFile(csvFiles[0])
	if err != nil {
		t.Fatalf("Failed to read CSV: %v", err)
	}
	contentStr := string(content)

	if !strings.Contains(contentStr, "email.sender.address") {
		t.Error("CSV missing email.sender.address header")
	}
	if !strings.Contains(contentStr, "victim@example.com") {
		t.Error("CSV missing email value")
	}

	if stats.TotalNewIOCs != 1 {
		t.Errorf("Expected TotalNewIOCs=1, got %d", stats.TotalNewIOCs)
	}
}

func TestProcessIOCsToCSV_MultipleTypes(t *testing.T) {
	logger := slog.Default()
	tempDir := t.TempDir()

	iocs := []IOC{
		{IType: "ip", IP: "1.2.3.4", Confidence: 90},
		{IType: "domain", Value: "evil.com", Confidence: 85},
		{IType: "hash_md5", Value: "d41d8cd98f00b204e9800998ecf8427e", Confidence: 95},
	}

	existingFiles := make(map[string]bool)

	csvFiles, stats, err := processIOCsToCSV(iocs, tempDir, existingFiles, logger)
	if err != nil {
		t.Fatalf("processIOCsToCSV failed: %v", err)
	}

	if len(csvFiles) != 3 {
		t.Errorf("Expected 3 CSV files, got %d", len(csvFiles))
	}

	if stats.TotalNewIOCs != 3 {
		t.Errorf("Expected TotalNewIOCs=3, got %d", stats.TotalNewIOCs)
	}

	// Verify filenames
	filenames := make(map[string]bool)
	for _, f := range csvFiles {
		filenames[filepath.Base(f)] = true
	}

	expectedFiles := []string{
		"anomali_threatstream_ip.csv",
		"anomali_threatstream_domain.csv",
		"anomali_threatstream_hash_md5.csv",
	}

	for _, expected := range expectedFiles {
		if !filenames[expected] {
			t.Errorf("Missing expected file: %s", expected)
		}
	}
}

func TestProcessIOCsToCSV_Deduplication(t *testing.T) {
	logger := slog.Default()
	tempDir := t.TempDir()

	// Same IP twice - later one should win
	iocs := []IOC{
		{
			IType:      "ip",
			IP:         "1.2.3.4",
			Confidence: 50, // Earlier, lower confidence
			ThreatType: "suspicious",
			Source:     "first",
		},
		{
			IType:      "ip",
			IP:         "1.2.3.4",
			Confidence: 95, // Later, higher confidence (should win)
			ThreatType: "c2",
			Source:     "second",
		},
	}

	existingFiles := make(map[string]bool)

	csvFiles, _, err := processIOCsToCSV(iocs, tempDir, existingFiles, logger)
	if err != nil {
		t.Fatalf("processIOCsToCSV failed: %v", err)
	}

	content, err := os.ReadFile(csvFiles[0])
	if err != nil {
		t.Fatalf("Failed to read CSV file: %v", err)
	}

	contentStr := string(content)

	// Should have the later entry (confidence 95)
	if !strings.Contains(contentStr, "95") {
		t.Error("CSV should contain confidence '95' from later entry")
	}
	if !strings.Contains(contentStr, "second") {
		t.Error("CSV should contain source 'second' from later entry")
	}

	// Count occurrences of the IP - should only appear once
	count := strings.Count(contentStr, "1.2.3.4")
	if count != 1 {
		t.Errorf("IP '1.2.3.4' should appear exactly once, found %d times", count)
	}
}

func TestExtractNextToken(t *testing.T) {
	logger := slog.Default()

	// Create test IOCs for cases that need them
	testIOCs := []IOC{
		{UpdateID: "12345"},
	}

	tests := []struct {
		name     string
		meta     map[string]interface{}
		iocs     []IOC
		expected string
	}{
		{
			name:     "nil meta",
			meta:     nil,
			iocs:     testIOCs,
			expected: "",
		},
		{
			name:     "empty meta",
			meta:     map[string]interface{}{},
			iocs:     testIOCs,
			expected: "",
		},
		{
			name:     "empty iocs",
			meta:     map[string]interface{}{"next": "https://api.example.com/v2/indicators?update_id__gt=1000"},
			iocs:     []IOC{},
			expected: "",
		},
		{
			name: "meta with next URL containing update_id__gt",
			meta: map[string]interface{}{
				"next": "https://api.example.com/v2/indicators?update_id__gt=1000&limit=1000",
			},
			iocs:     testIOCs,
			expected: "1000",
		},
		{
			name: "meta with next URL containing search_after",
			meta: map[string]interface{}{
				"next": "https://api.example.com/v2/indicators?search_after=2000&limit=1000",
			},
			iocs:     testIOCs,
			expected: "2000",
		},
		{
			name: "meta with next URL containing from_update_id",
			meta: map[string]interface{}{
				"next": "https://api.example.com/v2/indicators?from_update_id=3000&limit=1000",
			},
			iocs:     testIOCs,
			expected: "3000",
		},
		{
			name: "meta with next URL without pagination params falls back to last IOC",
			meta: map[string]interface{}{
				"next": "https://api.example.com/v2/indicators?limit=1000",
			},
			iocs:     testIOCs,
			expected: "12345",
		},
		{
			name: "meta with empty next",
			meta: map[string]interface{}{
				"next": "",
			},
			iocs:     testIOCs,
			expected: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := extractNextToken(tt.meta, tt.iocs, logger)
			if result != tt.expected {
				t.Errorf("extractNextToken() = %q, expected %q", result, tt.expected)
			}
		})
	}
}

func TestIOCTypeMappings(t *testing.T) {
	// Verify all expected IOC types have mappings
	expectedTypes := []string{"ip", "domain", "url", "email", "hash_md5", "hash_sha1", "hash_sha256"}

	for _, iocType := range expectedTypes {
		mapping, ok := iocTypeMappings[iocType]
		if !ok {
			t.Errorf("Missing mapping for IOC type: %s", iocType)
			continue
		}

		if len(mapping.Columns) != 7 {
			t.Errorf("IOC type %s should have 7 columns, got %d", iocType, len(mapping.Columns))
		}

		if mapping.PrimaryField == "" {
			t.Errorf("IOC type %s has empty PrimaryField", iocType)
		}

		// Verify expected columns exist
		expectedCols := []string{"confidence", "threat_type", "severity", "source", "tags", "expiration_ts"}
		for _, col := range expectedCols {
			found := false
			for _, c := range mapping.Columns {
				if c == col {
					found = true
					break
				}
			}
			if !found {
				t.Errorf("IOC type %s missing column: %s", iocType, col)
			}
		}
	}
}

// TestIsTestMode tests the TEST_MODE environment variable detection
func TestIsTestMode(t *testing.T) {
	tests := []struct {
		name     string
		envValue string
		expected bool
	}{
		{"true lowercase", "true", true},
		{"TRUE uppercase", "TRUE", true},
		{"True mixed", "True", true},
		{"1", "1", true},
		{"yes", "yes", true},
		{"YES", "YES", true},
		{"false", "false", false},
		{"0", "0", false},
		{"no", "no", false},
		{"empty", "", false},
		{"random", "random", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Set environment variable
			if tt.envValue != "" {
				os.Setenv("TEST_MODE", tt.envValue)
			} else {
				os.Unsetenv("TEST_MODE")
			}
			defer os.Unsetenv("TEST_MODE")

			result := isTestMode()
			if result != tt.expected {
				t.Errorf("isTestMode() with TEST_MODE=%q = %v, expected %v", tt.envValue, result, tt.expected)
			}
		})
	}
}

// TestMapToIOC tests the conversion of a map to an IOC struct
func TestMapToIOC(t *testing.T) {
	tests := []struct {
		name     string
		input    map[string]interface{}
		expected IOC
	}{
		{
			name: "complete IOC",
			input: map[string]interface{}{
				"itype":         "ip",
				"ip":            "1.2.3.4",
				"value":         "test-value",
				"confidence":    90,
				"threat_type":   "malware",
				"source":        "test-source",
				"expiration_ts": "2024-12-31",
				"update_id":     "12345",
				"tags": []interface{}{
					map[string]interface{}{"name": "botnet"},
					map[string]interface{}{"name": "c2"},
				},
			},
			expected: IOC{
				IType:        "ip",
				IP:           "1.2.3.4",
				Value:        "test-value",
				Confidence:   90,
				ThreatType:   "malware",
				Source:       "test-source",
				ExpirationTs: "2024-12-31",
				UpdateID:     "12345",
				Tags:         []map[string]string{{"name": "botnet"}, {"name": "c2"}},
			},
		},
		{
			name: "minimal IOC",
			input: map[string]interface{}{
				"itype": "domain",
				"value": "evil.com",
			},
			expected: IOC{
				IType: "domain",
				Value: "evil.com",
			},
		},
		{
			name:     "empty map",
			input:    map[string]interface{}{},
			expected: IOC{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := mapToIOC(tt.input)
			if !reflect.DeepEqual(result, tt.expected) {
				t.Errorf("mapToIOC() =\n  %+v\nwant\n  %+v", result, tt.expected)
			}
		})
	}
}

// TestGetMaxUpdateID tests extraction of maximum update_id from IOCs
func TestGetMaxUpdateID(t *testing.T) {
	tests := []struct {
		name     string
		iocs     []IOC
		expected string
	}{
		{
			name:     "empty list",
			iocs:     []IOC{},
			expected: "",
		},
		{
			name: "single IOC",
			iocs: []IOC{
				{UpdateID: "12345"},
			},
			expected: "12345",
		},
		{
			name: "multiple IOCs ascending",
			iocs: []IOC{
				{UpdateID: "100"},
				{UpdateID: "200"},
				{UpdateID: "300"},
			},
			expected: "300",
		},
		{
			name: "multiple IOCs descending",
			iocs: []IOC{
				{UpdateID: "300"},
				{UpdateID: "200"},
				{UpdateID: "100"},
			},
			expected: "300",
		},
		{
			name: "IOCs with nil update_id",
			iocs: []IOC{
				{UpdateID: nil},
				{UpdateID: "500"},
				{UpdateID: nil},
			},
			expected: "500",
		},
		{
			name: "IOCs with numeric update_id",
			iocs: []IOC{
				{UpdateID: float64(100)},
				{UpdateID: float64(999)},
			},
			expected: "999",
		},
		{
			name: "numeric IDs with varying lengths - 9 vs 10",
			iocs: []IOC{
				{UpdateID: "9"},
				{UpdateID: "10"},
			},
			expected: "10",
		},
		{
			name: "numeric IDs with varying lengths - large numbers",
			iocs: []IOC{
				{UpdateID: "999"},
				{UpdateID: "1000"},
				{UpdateID: "99"},
			},
			expected: "1000",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := getMaxUpdateID(tt.iocs)
			if result != tt.expected {
				t.Errorf("getMaxUpdateID() = %q, expected %q", result, tt.expected)
			}
		})
	}
}

// TestGetMetaTotalCount tests extraction of total_count from meta
func TestGetMetaTotalCount(t *testing.T) {
	tests := []struct {
		name     string
		meta     map[string]interface{}
		expected int64
	}{
		{
			name:     "nil meta",
			meta:     nil,
			expected: 0,
		},
		{
			name:     "empty meta",
			meta:     map[string]interface{}{},
			expected: 0,
		},
		{
			name:     "float64 total_count",
			meta:     map[string]interface{}{"total_count": float64(100)},
			expected: 100,
		},
		{
			name:     "int64 total_count",
			meta:     map[string]interface{}{"total_count": int64(200)},
			expected: 200,
		},
		{
			name:     "int total_count",
			meta:     map[string]interface{}{"total_count": 300},
			expected: 300,
		},
		{
			name:     "string total_count",
			meta:     map[string]interface{}{"total_count": "400"},
			expected: 400,
		},
		{
			name:     "json.Number total_count",
			meta:     map[string]interface{}{"total_count": json.Number("561780728")},
			expected: 561780728,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := getMetaTotalCount(tt.meta)
			if result != tt.expected {
				t.Errorf("getMetaTotalCount() = %d, expected %d", result, tt.expected)
			}
		})
	}
}

// TestGetMetaNextURL tests extraction of next URL from meta
func TestGetMetaNextURL(t *testing.T) {
	tests := []struct {
		name     string
		meta     map[string]interface{}
		expected string
	}{
		{
			name:     "nil meta",
			meta:     nil,
			expected: "",
		},
		{
			name:     "empty meta",
			meta:     map[string]interface{}{},
			expected: "",
		},
		{
			name:     "valid next URL",
			meta:     map[string]interface{}{"next": "https://api.example.com/next"},
			expected: "https://api.example.com/next",
		},
		{
			name:     "nil next",
			meta:     map[string]interface{}{"next": nil},
			expected: "",
		},
		{
			name:     "non-string next",
			meta:     map[string]interface{}{"next": 123},
			expected: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := getMetaNextURL(tt.meta)
			if result != tt.expected {
				t.Errorf("getMetaNextURL() = %q, expected %q", result, tt.expected)
			}
		})
	}
}

// TestGetJobID tests the job ID retrieval function
func TestGetJobID(t *testing.T) {
	tests := []struct {
		name     string
		job      *IngestJob
		expected string
	}{
		{
			name:     "nil job",
			job:      nil,
			expected: "pagination-call",
		},
		{
			name:     "valid job",
			job:      &IngestJob{ID: "test-job-123"},
			expected: "test-job-123",
		},
		{
			name:     "job with empty ID",
			job:      &IngestJob{ID: ""},
			expected: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := getJobID(tt.job)
			if result != tt.expected {
				t.Errorf("getJobID() = %q, expected %q", result, tt.expected)
			}
		})
	}
}

// TestGetLastUpdateIDFromIOCs tests extraction of update_id from last IOC
func TestGetLastUpdateIDFromIOCs(t *testing.T) {
	tests := []struct {
		name     string
		iocs     []IOC
		expected string
	}{
		{
			name:     "empty list",
			iocs:     []IOC{},
			expected: "",
		},
		{
			name: "single IOC",
			iocs: []IOC{
				{UpdateID: "12345"},
			},
			expected: "12345",
		},
		{
			name: "multiple IOCs - gets last",
			iocs: []IOC{
				{UpdateID: "100"},
				{UpdateID: "200"},
				{UpdateID: "300"},
			},
			expected: "300",
		},
		{
			name: "last IOC has nil update_id",
			iocs: []IOC{
				{UpdateID: "100"},
				{UpdateID: nil},
			},
			expected: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := getLastUpdateIDFromIOCs(tt.iocs)
			if result != tt.expected {
				t.Errorf("getLastUpdateIDFromIOCs() = %q, expected %q", result, tt.expected)
			}
		})
	}
}

// TestProcessIOCsToCSV_HashTypes tests CSV processing for all hash types
func TestProcessIOCsToCSV_HashTypes(t *testing.T) {
	logger := slog.Default()
	tempDir := t.TempDir()

	iocs := []IOC{
		{IType: "hash_md5", Value: "d41d8cd98f00b204e9800998ecf8427e", Confidence: 90},
		{IType: "hash_sha1", Value: "da39a3ee5e6b4b0d3255bfef95601890afd80709", Confidence: 85},
		{IType: "hash_sha256", Value: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", Confidence: 95},
	}

	existingFiles := make(map[string]bool)

	csvFiles, stats, err := processIOCsToCSV(iocs, tempDir, existingFiles, logger)
	if err != nil {
		t.Fatalf("processIOCsToCSV failed: %v", err)
	}

	if len(csvFiles) != 3 {
		t.Errorf("Expected 3 CSV files, got %d", len(csvFiles))
	}

	if stats.TotalNewIOCs != 3 {
		t.Errorf("Expected TotalNewIOCs=3, got %d", stats.TotalNewIOCs)
	}

	// Verify filenames for each hash type
	filenames := make(map[string]bool)
	for _, f := range csvFiles {
		filenames[filepath.Base(f)] = true
	}

	expectedFiles := []string{
		"anomali_threatstream_hash_md5.csv",
		"anomali_threatstream_hash_sha1.csv",
		"anomali_threatstream_hash_sha256.csv",
	}

	for _, expected := range expectedFiles {
		if !filenames[expected] {
			t.Errorf("Missing expected file: %s", expected)
		}
	}
}

// TestProcessIOCsToCSV_URLType tests CSV processing for URL IOCs
func TestProcessIOCsToCSV_URLType(t *testing.T) {
	logger := slog.Default()
	tempDir := t.TempDir()

	iocs := []IOC{
		{
			IType:        "url",
			Value:        "http://evil.com/malware.exe",
			Confidence:   90,
			ThreatType:   "malware",
			Source:       "test",
			Tags:         []map[string]string{{"name": "phishing"}},
			ExpirationTs: "2024-12-31",
		},
	}

	existingFiles := make(map[string]bool)

	csvFiles, _, err := processIOCsToCSV(iocs, tempDir, existingFiles, logger)
	if err != nil {
		t.Fatalf("processIOCsToCSV failed: %v", err)
	}

	if len(csvFiles) != 1 {
		t.Errorf("Expected 1 CSV file, got %d", len(csvFiles))
	}

	filename := filepath.Base(csvFiles[0])
	if filename != "anomali_threatstream_url.csv" {
		t.Errorf("Expected filename 'anomali_threatstream_url.csv', got %q", filename)
	}

	// Verify file contents
	content, err := os.ReadFile(csvFiles[0])
	if err != nil {
		t.Fatalf("Failed to read CSV file: %v", err)
	}

	contentStr := string(content)
	if !strings.Contains(contentStr, "url.original") {
		t.Error("CSV missing header column 'url.original'")
	}
	if !strings.Contains(contentStr, "http://evil.com/malware.exe") {
		t.Error("CSV missing URL value")
	}
}

// TestProcessIOCsToCSV_EmailType tests CSV processing for email IOCs
func TestProcessIOCsToCSV_EmailType(t *testing.T) {
	logger := slog.Default()
	tempDir := t.TempDir()

	iocs := []IOC{
		{
			IType:        "email",
			Value:        "malicious@evil.com",
			Confidence:   85,
			ThreatType:   "phishing",
			Source:       "test",
			Tags:         nil,
			ExpirationTs: "",
		},
	}

	existingFiles := make(map[string]bool)

	csvFiles, _, err := processIOCsToCSV(iocs, tempDir, existingFiles, logger)
	if err != nil {
		t.Fatalf("processIOCsToCSV failed: %v", err)
	}

	if len(csvFiles) != 1 {
		t.Errorf("Expected 1 CSV file, got %d", len(csvFiles))
	}

	filename := filepath.Base(csvFiles[0])
	if filename != "anomali_threatstream_email.csv" {
		t.Errorf("Expected filename 'anomali_threatstream_email.csv', got %q", filename)
	}

	// Verify file contents
	content, err := os.ReadFile(csvFiles[0])
	if err != nil {
		t.Fatalf("Failed to read CSV file: %v", err)
	}

	contentStr := string(content)
	if !strings.Contains(contentStr, "email.sender.address") {
		t.Error("CSV missing header column 'email.sender.address'")
	}
	if !strings.Contains(contentStr, "malicious@evil.com") {
		t.Error("CSV missing email value")
	}
}

// TestProcessIOCsToCSV_ITypeMapping tests IOC type mapping for various prefixes
func TestProcessIOCsToCSV_ITypeMapping(t *testing.T) {
	logger := slog.Default()
	tempDir := t.TempDir()

	// Test all mal_* and apt_* prefixes
	iocs := []IOC{
		{IType: "mal_ip", IP: "1.1.1.1", Confidence: 90},
		{IType: "c2_ip", IP: "2.2.2.2", Confidence: 90},
		{IType: "apt_ip", IP: "3.3.3.3", Confidence: 90},
		{IType: "mal_domain", Value: "mal.com", Confidence: 90},
		{IType: "c2_domain", Value: "c2.com", Confidence: 90},
		{IType: "apt_domain", Value: "apt.com", Confidence: 90},
		{IType: "mal_url", Value: "http://mal.com", Confidence: 90},
		{IType: "apt_url", Value: "http://apt.com", Confidence: 90},
		{IType: "apt_email", Value: "apt@evil.com", Confidence: 90},
		{IType: "mal_email", Value: "mal@evil.com", Confidence: 90},
		{IType: "apt_md5", Value: "d41d8cd98f00b204e9800998ecf8427e", Confidence: 90},
		{IType: "mal_md5", Value: "098f6bcd4621d373cade4e832627b4f6", Confidence: 90},
		{IType: "apt_sha1", Value: "da39a3ee5e6b4b0d3255bfef95601890afd80709", Confidence: 90},
		{IType: "mal_sha1", Value: "a94a8fe5ccb19ba61c4c0873d391e987982fbbd3", Confidence: 90},
		{IType: "apt_sha256", Value: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", Confidence: 90},
		{IType: "mal_sha256", Value: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", Confidence: 90},
	}

	existingFiles := make(map[string]bool)

	csvFiles, stats, err := processIOCsToCSV(iocs, tempDir, existingFiles, logger)
	if err != nil {
		t.Fatalf("processIOCsToCSV failed: %v", err)
	}

	// Should create 7 files (ip, domain, url, email, hash_md5, hash_sha1, hash_sha256)
	if len(csvFiles) != 7 {
		t.Errorf("Expected 7 CSV files, got %d", len(csvFiles))
	}

	if stats.TotalNewIOCs != 16 {
		t.Errorf("Expected TotalNewIOCs=16, got %d", stats.TotalNewIOCs)
	}

	// Verify IP file has all 3 IPs
	for _, f := range csvFiles {
		if strings.Contains(f, "_ip.csv") {
			content, _ := os.ReadFile(f)
			contentStr := string(content)
			if !strings.Contains(contentStr, "1.1.1.1") {
				t.Error("IP file missing mal_ip")
			}
			if !strings.Contains(contentStr, "2.2.2.2") {
				t.Error("IP file missing c2_ip")
			}
			if !strings.Contains(contentStr, "3.3.3.3") {
				t.Error("IP file missing apt_ip")
			}
		}
	}
}

// TestProcessIOCsToCSV_InvalidExistingCSV tests handling of invalid existing CSV data
func TestProcessIOCsToCSV_InvalidExistingCSV(t *testing.T) {
	logger := slog.Default()
	tempDir := t.TempDir()

	// Existing file with incompatible columns
	existingCSV := `wrong_column,data
something,value
`
	// Write existing data to a temp file (simulating downloaded existing file)
	existingFilePath := filepath.Join(tempDir, "existing_anomali_threatstream_ip.csv")
	if err := os.WriteFile(existingFilePath, []byte(existingCSV), 0644); err != nil {
		t.Fatalf("Failed to write existing file: %v", err)
	}

	existingFilePaths := map[string]bool{
		"anomali_threatstream_ip.csv": true,
	}

	iocs := []IOC{
		{IType: "ip", IP: "1.2.3.4", Confidence: 90},
	}

	csvFiles, _, err := processIOCsToCSV(iocs, tempDir, existingFilePaths, logger)
	if err != nil {
		t.Fatalf("processIOCsToCSV failed: %v", err)
	}

	// Should still create file with new data
	if len(csvFiles) != 1 {
		t.Errorf("Expected 1 CSV file, got %d", len(csvFiles))
	}

	// Verify new data is present
	content, _ := os.ReadFile(csvFiles[0])
	contentStr := string(content)
	if !strings.Contains(contentStr, "1.2.3.4") {
		t.Error("CSV missing new IP value")
	}
	if !strings.Contains(contentStr, "destination.ip") {
		t.Error("CSV missing correct header")
	}
}

// TestProcessIOCsToCSV_EmptyPrimaryValue tests handling of IOCs with empty primary values
func TestProcessIOCsToCSV_EmptyPrimaryValue(t *testing.T) {
	logger := slog.Default()
	tempDir := t.TempDir()

	iocs := []IOC{
		{IType: "ip", IP: "", Confidence: 90},        // Empty IP
		{IType: "domain", Value: "", Confidence: 90}, // Empty domain
		{IType: "ip", IP: "1.2.3.4", Confidence: 90}, // Valid IP
	}

	existingFiles := make(map[string]bool)

	csvFiles, stats, err := processIOCsToCSV(iocs, tempDir, existingFiles, logger)
	if err != nil {
		t.Fatalf("processIOCsToCSV failed: %v", err)
	}

	// The function creates files for each type encountered, but empty values are filtered from rows
	// Should create 2 files (ip and domain), but domain will have no data rows
	if len(csvFiles) != 2 {
		t.Errorf("Expected 2 CSV files (ip and domain), got %d", len(csvFiles))
	}

	// Find the IP file and verify contents
	for _, f := range csvFiles {
		if strings.Contains(f, "_ip.csv") {
			content, _ := os.ReadFile(f)
			contentStr := string(content)

			// Count non-header lines with IPs
			lines := strings.Split(strings.TrimSpace(contentStr), "\n")
			dataLines := 0
			for _, line := range lines {
				if !strings.HasPrefix(line, "destination.ip") && line != "" {
					dataLines++
				}
			}
			if dataLines != 1 {
				t.Errorf("Expected 1 data line (empty IP filtered), got %d", dataLines)
			}
		}
	}

	// Stats should show 3 total IOCs processed
	if stats.TotalNewIOCs != 3 {
		t.Errorf("Expected TotalNewIOCs=3, got %d", stats.TotalNewIOCs)
	}
}

// TestNoHardcodedDefinitionIDs ensures no hardcoded UUIDs in source code
func TestNoHardcodedDefinitionIDs(t *testing.T) {
	content, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatalf("Failed to read main.go: %v", err)
	}

	contentStr := string(content)

	// Check for hardcoded 32-character hex strings that look like definition IDs
	// Pattern: 32 consecutive hex characters
	if strings.Contains(contentStr, `DefinitionID: &"`) {
		// Look for hardcoded UUIDs in DefinitionID fields
		lines := strings.Split(contentStr, "\n")
		for i, line := range lines {
			if strings.Contains(line, "DefinitionID") && strings.Contains(line, `"`) {
				// Check if it's a descriptive name vs UUID
				if !strings.Contains(line, `"Anomali API"`) &&
					!strings.Contains(line, "apiIntegrationName") {
					// Count hex chars in line
					hexCount := 0
					for _, c := range line {
						if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') {
							hexCount++
						}
					}
					if hexCount >= 32 {
						t.Errorf("Line %d may contain hardcoded definition ID: %s", i+1, strings.TrimSpace(line))
					}
				}
			}
		}
	}

	// Verify descriptive API name is used
	if !strings.Contains(contentStr, `"Anomali API"`) {
		t.Error("Should use descriptive definition_id='Anomali API'")
	}
}

// The function's request and response, and the two collections it writes, have JSON
// schemas the platform enforces. These tests pin the JSON field names to those schemas,
// so a renamed struct tag fails here instead of in production.

func TestIngestRequestUnmarshalsSchemaFields(t *testing.T) {
	body := `{"repository":"search-all","status":"active","type":"ip","trustedcircles":"1,2",
		"feed_id":"9","modified_ts_gt":"2024-01-01","update_id_gt":"5","confidence_gte":70,
		"limit":500,"next":"cursor","max_batch_size_mb":10,"max_fetch_time_seconds":120}`

	var req IngestRequest
	if err := json.Unmarshal([]byte(body), &req); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	if req.Repository != "search-all" || req.Status != "active" || req.Type != "ip" {
		t.Errorf("basic fields = %q/%q/%q", req.Repository, req.Status, req.Type)
	}
	if req.TrustedCircles != "1,2" || req.FeedID != "9" || req.ModifiedTsGt != "2024-01-01" || req.UpdateIDGt != "5" {
		t.Errorf("filter fields not read: %+v", req)
	}
	if req.ConfidenceGte == nil || *req.ConfidenceGte != 70 {
		t.Errorf("ConfidenceGte = %v, want 70", req.ConfidenceGte)
	}
	// Unset confidence filters must stay nil so they aren't sent to Anomali as 0.
	if req.ConfidenceGt != nil || req.ConfidenceLt != nil || req.ConfidenceLte != nil {
		t.Errorf("unset confidence filters should be nil: gt=%v lt=%v lte=%v", req.ConfidenceGt, req.ConfidenceLt, req.ConfidenceLte)
	}
	if req.Limit != 500 || req.Next != "cursor" || req.MaxBatchSizeMB != 10 || req.MaxFetchTimeSeconds != 120 {
		t.Errorf("paging fields = limit %d next %q batch %d time %d", req.Limit, req.Next, req.MaxBatchSizeMB, req.MaxFetchTimeSeconds)
	}
}

func TestIngestRequestFieldsMatchRequestSchema(t *testing.T) {
	schemaKeys := schemaProperties(t, "request_schema.json")
	for _, tag := range jsonTags(IngestRequest{}) {
		if !schemaKeys[tag] {
			t.Errorf("IngestRequest field %q is not in request_schema.json, so a workflow can't send it", tag)
		}
	}
}

func TestIngestResponseMarshalsRequiredSchemaFields(t *testing.T) {
	resp := IngestResponse{
		Message:       "Processed 1 IOCs into 1 lookup files",
		TotalIOCs:     1,
		FilesCreated:  1,
		UploadResults: []map[string]interface{}{{"file": "a.csv", "status": "success"}},
		JobID:         "job-1",
	}
	got := marshalToMap(t, resp)

	for _, key := range schemaRequired(t, "response_schema.json") {
		if _, ok := got[key]; !ok {
			t.Errorf("response is missing required field %q: %v", key, got)
		}
	}
	// Optional fields are omitted when empty rather than sent as null or "".
	for _, key := range []string{"meta", "next", "process_stats", "partial", "fetch_error"} {
		if _, ok := got[key]; ok {
			t.Errorf("empty optional field %q should be omitted, got %v", key, got[key])
		}
	}
}

func TestIngestJobMarshalsToCollectionSchema(t *testing.T) {
	job := IngestJob{
		ID:               "job-1",
		CreatedTimestamp: "2024-01-01T10:00:00Z",
		State:            JobFailed,
		Error:            "boom",
		IOCType:          "ip",
		Parameters:       map[string]interface{}{"search_after": "5"},
	}
	assertMatchesCollectionSchema(t, marshalToMap(t, job), "../../collections/ingest_jobs.json")

	// A job without an error doesn't write an empty error field.
	job.Error = ""
	if _, ok := marshalToMap(t, job)["error"]; ok {
		t.Error("empty error should be omitted from the stored job")
	}
}

func TestLastUpdateTrackerMarshalsToCollectionSchema(t *testing.T) {
	tracker := LastUpdateTracker{
		CreatedTimestamp: "2024-01-01T10:00:00Z",
		TotalCount:       1000,
		NextURL:          "https://api.example.com/next",
		UpdateID:         "12345",
	}
	got := marshalToMap(t, tracker)
	assertMatchesCollectionSchema(t, got, "../../collections/update_id_tracker.json")
	if got["update_id"] != "12345" {
		t.Errorf("update_id = %v, want \"12345\"", got["update_id"])
	}
}

func marshalToMap(t *testing.T, v interface{}) map[string]interface{} {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var m map[string]interface{}
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	return m
}

func loadSchema(t *testing.T, path string) map[string]interface{} {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var schema map[string]interface{}
	if err := json.Unmarshal(b, &schema); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	return schema
}

func schemaProperties(t *testing.T, path string) map[string]bool {
	t.Helper()
	props, _ := loadSchema(t, path)["properties"].(map[string]interface{})
	keys := make(map[string]bool, len(props))
	for k := range props {
		keys[k] = true
	}
	return keys
}

func schemaRequired(t *testing.T, path string) []string {
	t.Helper()
	var required []string
	for _, r := range loadSchema(t, path)["required"].([]interface{}) {
		required = append(required, r.(string))
	}
	return required
}

// assertMatchesCollectionSchema checks that every stored field is declared in the
// collection schema and every required field is present.
func assertMatchesCollectionSchema(t *testing.T, got map[string]interface{}, path string) {
	t.Helper()
	props := schemaProperties(t, path)
	for key := range got {
		if !props[key] {
			t.Errorf("%s: field %q is not in the collection schema", path, key)
		}
	}
	for _, key := range schemaRequired(t, path) {
		if _, ok := got[key]; !ok {
			t.Errorf("%s: required field %q is missing", path, key)
		}
	}
}

// jsonTags returns the JSON names of a struct's exported fields.
func jsonTags(v interface{}) []string {
	var tags []string
	typ := reflect.TypeOf(v)
	for i := 0; i < typ.NumField(); i++ {
		tag := strings.Split(typ.Field(i).Tag.Get("json"), ",")[0]
		if tag != "" && tag != "-" {
			tags = append(tags, tag)
		}
	}
	return tags
}

// TestConstants tests that constants are defined correctly
func TestConstants(t *testing.T) {
	// Test collection names
	if CollectionUpdateTracker != "update_id_tracker" {
		t.Errorf("CollectionUpdateTracker = %q, expected 'update_id_tracker'", CollectionUpdateTracker)
	}
	if CollectionIngestJobs != "ingest_jobs" {
		t.Errorf("CollectionIngestJobs = %q, expected 'ingest_jobs'", CollectionIngestJobs)
	}

	// Test key names
	if KeyLastUpdate != "last_update" {
		t.Errorf("KeyLastUpdate = %q, expected 'last_update'", KeyLastUpdate)
	}

	// Test job states
	if JobRunning != "running" {
		t.Errorf("JobRunning = %q, expected 'running'", JobRunning)
	}
	if JobCompleted != "completed" {
		t.Errorf("JobCompleted = %q, expected 'completed'", JobCompleted)
	}
	if JobFailed != "failed" {
		t.Errorf("JobFailed = %q, expected 'failed'", JobFailed)
	}
}

// ============================================================================
// Collections Tests - Using Mock Interfaces
// ============================================================================

// TestGetLastUpdateIDNotFound tests get_last_update_id when no previous update exists
func TestGetLastUpdateIDNotFound(t *testing.T) {
	logger := slog.Default()
	ctx := context.Background()

	mockStorage := NewMockCustomStorage()
	mockStorage.GetObjectFunc = func(params *custom_storage.GetObjectParams, writer io.Writer) (*custom_storage.GetObjectOK, error) {
		return nil, mockAPIError(404, "Object not found")
	}

	result, err := getLastUpdateIDWithClient(ctx, mockStorage, "", logger)

	if err != nil {
		t.Errorf("Expected no error for not found, got: %v", err)
	}
	if result != nil {
		t.Errorf("Expected nil result for not found, got: %+v", result)
	}

	// Verify the correct collection and key were used
	if len(mockStorage.GetObjectCalls) != 1 {
		t.Errorf("Expected 1 GetObject call, got %d", len(mockStorage.GetObjectCalls))
	}
	if mockStorage.GetObjectCalls[0].CollectionName != CollectionUpdateTracker {
		t.Errorf("Expected collection %q, got %q", CollectionUpdateTracker, mockStorage.GetObjectCalls[0].CollectionName)
	}
	if mockStorage.GetObjectCalls[0].ObjectKey != KeyLastUpdate {
		t.Errorf("Expected key %q, got %q", KeyLastUpdate, mockStorage.GetObjectCalls[0].ObjectKey)
	}
}

// TestGetLastUpdateIDSuccess tests get_last_update_id when previous update exists
func TestGetLastUpdateIDSuccess(t *testing.T) {
	logger := slog.Default()
	ctx := context.Background()

	expectedTracker := &LastUpdateTracker{
		UpdateID:         "12345",
		CreatedTimestamp: "2024-01-01T10:00:00Z",
		TotalCount:       1000,
	}

	mockStorage := NewMockCustomStorage()
	mockStorage.GetObjectFunc = func(params *custom_storage.GetObjectParams, writer io.Writer) (*custom_storage.GetObjectOK, error) {
		data := marshalUpdateTracker(expectedTracker)
		writer.Write(data)
		return &custom_storage.GetObjectOK{}, nil
	}

	result, err := getLastUpdateIDWithClient(ctx, mockStorage, "", logger)

	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}
	if result == nil {
		t.Fatal("Expected non-nil result")
	}
	if result.UpdateID != expectedTracker.UpdateID {
		t.Errorf("UpdateID = %q, expected %q", result.UpdateID, expectedTracker.UpdateID)
	}
}

// TestGetLastUpdateIDWithType tests get_last_update_id with specific IOC type
func TestGetLastUpdateIDWithType(t *testing.T) {
	logger := slog.Default()
	ctx := context.Background()

	mockStorage := NewMockCustomStorage()
	mockStorage.GetObjectFunc = func(params *custom_storage.GetObjectParams, writer io.Writer) (*custom_storage.GetObjectOK, error) {
		return nil, mockAPIError(404, "Object not found")
	}

	_, _ = getLastUpdateIDWithClient(ctx, mockStorage, "ip", logger)

	// Verify type-specific key was used
	if len(mockStorage.GetObjectCalls) != 1 {
		t.Fatalf("Expected 1 GetObject call, got %d", len(mockStorage.GetObjectCalls))
	}
	expectedKey := "last_update_ip"
	if mockStorage.GetObjectCalls[0].ObjectKey != expectedKey {
		t.Errorf("Expected key %q, got %q", expectedKey, mockStorage.GetObjectCalls[0].ObjectKey)
	}
}

// TestSaveUpdateIDSuccess tests save_update_id success
func TestSaveUpdateIDSuccess(t *testing.T) {
	logger := slog.Default()
	ctx := context.Background()

	mockStorage := NewMockCustomStorage()
	mockStorage.PutObjectFunc = func(params *custom_storage.PutObjectParams) (*custom_storage.PutObjectOK, error) {
		return &custom_storage.PutObjectOK{}, nil
	}

	updateData := &LastUpdateTracker{
		UpdateID:         "12345",
		CreatedTimestamp: "2024-01-01T10:00:00Z",
	}

	err := saveUpdateIDWithClient(ctx, mockStorage, updateData, "", logger)

	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}

	// Verify the correct collection and key were used
	if len(mockStorage.PutObjectCalls) != 1 {
		t.Fatalf("Expected 1 PutObject call, got %d", len(mockStorage.PutObjectCalls))
	}
	if mockStorage.PutObjectCalls[0].CollectionName != CollectionUpdateTracker {
		t.Errorf("Expected collection %q, got %q", CollectionUpdateTracker, mockStorage.PutObjectCalls[0].CollectionName)
	}
	if mockStorage.PutObjectCalls[0].ObjectKey != KeyLastUpdate {
		t.Errorf("Expected key %q, got %q", KeyLastUpdate, mockStorage.PutObjectCalls[0].ObjectKey)
	}
}

// TestSaveUpdateIDWithType tests save_update_id with specific IOC type
func TestSaveUpdateIDWithType(t *testing.T) {
	logger := slog.Default()
	ctx := context.Background()

	mockStorage := NewMockCustomStorage()
	mockStorage.PutObjectFunc = func(params *custom_storage.PutObjectParams) (*custom_storage.PutObjectOK, error) {
		return &custom_storage.PutObjectOK{}, nil
	}

	updateData := &LastUpdateTracker{UpdateID: "12345"}

	_ = saveUpdateIDWithClient(ctx, mockStorage, updateData, "ip", logger)

	// Verify type-specific key was used
	if len(mockStorage.PutObjectCalls) != 1 {
		t.Fatalf("Expected 1 PutObject call, got %d", len(mockStorage.PutObjectCalls))
	}
	expectedKey := "last_update_ip"
	if mockStorage.PutObjectCalls[0].ObjectKey != expectedKey {
		t.Errorf("Expected key %q, got %q", expectedKey, mockStorage.PutObjectCalls[0].ObjectKey)
	}
}

// TestSaveUpdateIDError tests save_update_id error handling
func TestSaveUpdateIDError(t *testing.T) {
	logger := slog.Default()
	ctx := context.Background()

	mockStorage := NewMockCustomStorage()
	mockStorage.PutObjectFunc = func(params *custom_storage.PutObjectParams) (*custom_storage.PutObjectOK, error) {
		return nil, fmt.Errorf("storage unavailable")
	}

	updateData := &LastUpdateTracker{UpdateID: "12345"}

	err := saveUpdateIDWithClient(ctx, mockStorage, updateData, "", logger)

	if err == nil {
		t.Error("Expected error from PutObject failure")
	}
}

// TestCreateJobFirstRun tests create_job for first run (no previous update)
func TestCreateJobFirstRun(t *testing.T) {
	logger := slog.Default()
	ctx := context.Background()

	mockStorage := NewMockCustomStorage()
	mockStorage.PutObjectFunc = func(params *custom_storage.PutObjectParams) (*custom_storage.PutObjectOK, error) {
		return &custom_storage.PutObjectOK{}, nil
	}

	job, err := createJobWithClient(ctx, mockStorage, nil, "", logger)

	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}
	if job == nil {
		t.Fatal("Expected non-nil job")
	}
	if job.State != JobRunning {
		t.Errorf("Job state = %q, expected %q", job.State, JobRunning)
	}

	// Verify fresh start omits the cursor entirely (no update_id__gt, no search_after).
	// Some ThreatStream accounts reject a zero cursor with HTTP 400.
	if _, ok := job.Parameters["update_id__gt"]; ok {
		t.Errorf("Expected no update_id__gt for first run, got %v", job.Parameters["update_id__gt"])
	}
	if _, ok := job.Parameters["search_after"]; ok {
		t.Errorf("Expected no search_after for first run, got %v", job.Parameters["search_after"])
	}

	// Verify PutObject was called
	if len(mockStorage.PutObjectCalls) != 1 {
		t.Errorf("Expected 1 PutObject call, got %d", len(mockStorage.PutObjectCalls))
	}
}

// TestCreateJobIncrementalSync tests create_job for incremental sync (with previous update)
func TestCreateJobIncrementalSync(t *testing.T) {
	logger := slog.Default()
	ctx := context.Background()

	mockStorage := NewMockCustomStorage()
	mockStorage.PutObjectFunc = func(params *custom_storage.PutObjectParams) (*custom_storage.PutObjectOK, error) {
		return &custom_storage.PutObjectOK{}, nil
	}

	lastUpdate := &LastUpdateTracker{UpdateID: "12345"}

	job, err := createJobWithClient(ctx, mockStorage, lastUpdate, "ip", logger)

	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}
	if job == nil {
		t.Fatal("Expected non-nil job")
	}

	// Verify incremental sync parameters (stored as search_after cursor)
	if searchAfter, ok := job.Parameters["search_after"].(string); !ok || searchAfter != "12345" {
		t.Errorf("Expected search_after = '12345', got %v", job.Parameters["search_after"])
	}
	if job.IOCType != "ip" {
		t.Errorf("Job IOCType = %q, expected 'ip'", job.IOCType)
	}

	// Verify job ID includes type
	if !strings.Contains(job.ID, "_ip") {
		t.Errorf("Expected job ID to include '_ip', got %q", job.ID)
	}
}

// TestCreateJobError tests create_job error handling
func TestCreateJobError(t *testing.T) {
	logger := slog.Default()
	ctx := context.Background()

	mockStorage := NewMockCustomStorage()
	mockStorage.PutObjectFunc = func(params *custom_storage.PutObjectParams) (*custom_storage.PutObjectOK, error) {
		return nil, nil // nil response indicates failure
	}

	_, err := createJobWithClient(ctx, mockStorage, nil, "", logger)

	if err == nil {
		t.Error("Expected error for nil response")
	}
}

// TestUpdateJobSuccess tests update_job success
func TestUpdateJobSuccess(t *testing.T) {
	logger := slog.Default()
	ctx := context.Background()

	mockStorage := NewMockCustomStorage()
	mockStorage.PutObjectFunc = func(params *custom_storage.PutObjectParams) (*custom_storage.PutObjectOK, error) {
		return &custom_storage.PutObjectOK{}, nil
	}

	job := &IngestJob{
		ID:    "test-job-123",
		State: JobCompleted,
	}

	err := updateJobWithClient(ctx, mockStorage, job, logger)

	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}

	// Verify correct key was used
	if len(mockStorage.PutObjectCalls) != 1 {
		t.Fatalf("Expected 1 PutObject call, got %d", len(mockStorage.PutObjectCalls))
	}
	if mockStorage.PutObjectCalls[0].ObjectKey != "test-job-123" {
		t.Errorf("Expected key 'test-job-123', got %q", mockStorage.PutObjectCalls[0].ObjectKey)
	}
	if mockStorage.PutObjectCalls[0].CollectionName != CollectionIngestJobs {
		t.Errorf("Expected collection %q, got %q", CollectionIngestJobs, mockStorage.PutObjectCalls[0].CollectionName)
	}
}

// TestUpdateJobError tests update_job error handling
func TestUpdateJobError(t *testing.T) {
	logger := slog.Default()
	ctx := context.Background()

	mockStorage := NewMockCustomStorage()
	mockStorage.PutObjectFunc = func(params *custom_storage.PutObjectParams) (*custom_storage.PutObjectOK, error) {
		return nil, nil // nil response indicates failure
	}

	job := &IngestJob{ID: "test-job-123", State: JobCompleted}

	err := updateJobWithClient(ctx, mockStorage, job, logger)

	if err == nil {
		t.Error("Expected error for nil response")
	}
}

// TestClearUpdateIDForTypeSuccess tests clear_update_id_for_type success
func TestClearUpdateIDForTypeSuccess(t *testing.T) {
	logger := slog.Default()
	ctx := context.Background()

	mockStorage := NewMockCustomStorage()
	mockStorage.DeleteObjectFunc = func(params *custom_storage.DeleteObjectParams) (*custom_storage.DeleteObjectOK, error) {
		return &custom_storage.DeleteObjectOK{}, nil
	}

	err := clearUpdateIDForTypeWithClient(ctx, mockStorage, "ip", logger)

	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}

	// Verify correct key was deleted
	if len(mockStorage.DeleteObjectCalls) != 1 {
		t.Fatalf("Expected 1 DeleteObject call, got %d", len(mockStorage.DeleteObjectCalls))
	}
	expectedKey := "last_update_ip"
	if mockStorage.DeleteObjectCalls[0].ObjectKey != expectedKey {
		t.Errorf("Expected key %q, got %q", expectedKey, mockStorage.DeleteObjectCalls[0].ObjectKey)
	}
}

// TestClearUpdateIDForTypeNotFound tests clear_update_id_for_type when key doesn't exist
func TestClearUpdateIDForTypeNotFound(t *testing.T) {
	logger := slog.Default()
	ctx := context.Background()

	mockStorage := NewMockCustomStorage()
	mockStorage.DeleteObjectFunc = func(params *custom_storage.DeleteObjectParams) (*custom_storage.DeleteObjectOK, error) {
		return nil, mockAPIError(404, "Object not found")
	}

	err := clearUpdateIDForTypeWithClient(ctx, mockStorage, "domain", logger)

	// Should not error for 404 (not found is expected)
	if err != nil {
		t.Errorf("Expected no error for 404, got: %v", err)
	}
}

// TestClearCollectionDataSuccess tests clear_collection_data functionality
func TestClearCollectionDataSuccess(t *testing.T) {
	logger := slog.Default()
	ctx := context.Background()

	mockStorage := NewMockCustomStorage()
	mockStorage.DeleteObjectFunc = func(params *custom_storage.DeleteObjectParams) (*custom_storage.DeleteObjectOK, error) {
		return &custom_storage.DeleteObjectOK{}, nil
	}

	clearCollectionDataWithClient(ctx, mockStorage, logger)

	// Should clear 9 keys: last_update + 8 type-specific (ip, domain, url, email, hash, hash_md5, hash_sha1, hash_sha256)
	if len(mockStorage.DeleteObjectCalls) != 9 {
		t.Errorf("Expected 9 DeleteObject calls, got %d", len(mockStorage.DeleteObjectCalls))
	}

	// Verify keys that were deleted
	deletedKeys := make(map[string]bool)
	for _, call := range mockStorage.DeleteObjectCalls {
		deletedKeys[call.ObjectKey] = true
	}

	expectedKeys := []string{
		"last_update",
		"last_update_ip",
		"last_update_domain",
		"last_update_url",
		"last_update_email",
		"last_update_hash",
		"last_update_hash_md5",
		"last_update_hash_sha1",
		"last_update_hash_sha256",
	}

	for _, key := range expectedKeys {
		if !deletedKeys[key] {
			t.Errorf("Expected key %q to be deleted", key)
		}
	}
}

// TestClearCollectionDataErrorHandling tests clear_collection_data error handling
func TestClearCollectionDataErrorHandling(t *testing.T) {
	logger := slog.Default()
	ctx := context.Background()

	callCount := 0
	mockStorage := NewMockCustomStorage()
	mockStorage.DeleteObjectFunc = func(params *custom_storage.DeleteObjectParams) (*custom_storage.DeleteObjectOK, error) {
		callCount++
		// First call fails, rest succeed
		if callCount == 1 {
			return nil, mockAPIError(500, "Internal error")
		}
		return &custom_storage.DeleteObjectOK{}, nil
	}

	// Should not panic, just log errors
	clearCollectionDataWithClient(ctx, mockStorage, logger)

	// Should still attempt all 9 deletions
	if len(mockStorage.DeleteObjectCalls) != 9 {
		t.Errorf("Expected 9 DeleteObject calls despite errors, got %d", len(mockStorage.DeleteObjectCalls))
	}
}

// ============================================================================
// Query Params Tests
// ============================================================================

// TestBuildQueryParamsBasic tests buildQueryParams with basic parameters
func TestBuildQueryParamsBasic(t *testing.T) {
	req := IngestRequest{
		Status: "active",
		Type:   "ip",
		Limit:  1000,
	}

	job := &IngestJob{
		Parameters: map[string]interface{}{
			"search_after": "12345",
		},
	}

	params := buildQueryParams(req, job, "")

	// Verify required params
	if params["order_by"] != "update_id" {
		t.Errorf("Expected order_by = 'update_id', got %v", params["order_by"])
	}
	if params["status"] != "active" {
		t.Errorf("Expected status = 'active', got %v", params["status"])
	}
	if params["type"] != "ip" {
		t.Errorf("Expected type = 'ip', got %v", params["type"])
	}
	if params["limit"] != 1000 {
		t.Errorf("Expected limit = 1000, got %v", params["limit"])
	}
	if params["search_after"] != "12345" {
		t.Errorf("Expected search_after = '12345', got %v", params["search_after"])
	}
}

// TestBuildQueryParamsWithPagination tests buildQueryParams with pagination token
func TestBuildQueryParamsWithPagination(t *testing.T) {
	req := IngestRequest{
		Status: "active",
		Limit:  1000,
	}

	params := buildQueryParams(req, nil, "page_token_123")

	// Pagination token should be sent as search_after
	if params["search_after"] != "page_token_123" {
		t.Errorf("Expected search_after = 'page_token_123', got %v", params["search_after"])
	}
}

// TestBuildQueryParamsDefaultUpdateID tests buildQueryParams omits the cursor on cold start
func TestBuildQueryParamsDefaultUpdateID(t *testing.T) {
	req := IngestRequest{
		Limit: 1000,
	}

	params := buildQueryParams(req, nil, "")

	// Cold start (no job, no pagination): cursor must be omitted entirely.
	// Some ThreatStream accounts reject update_id__gt/search_after=0 with HTTP 400.
	if _, ok := params["search_after"]; ok {
		t.Errorf("Expected no search_after on cold start, got %v", params["search_after"])
	}
	if _, ok := params["update_id__gt"]; ok {
		t.Errorf("Expected no update_id__gt on cold start, got %v", params["update_id__gt"])
	}
}

// TestBuildQueryParamsConfidenceFilters tests buildQueryParams with confidence filters
func TestBuildQueryParamsConfidenceFilters(t *testing.T) {
	confidenceGte := 70
	confidenceLte := 95

	req := IngestRequest{
		Limit:         1000,
		ConfidenceGte: &confidenceGte,
		ConfidenceLte: &confidenceLte,
	}

	params := buildQueryParams(req, nil, "")

	if params["confidence__gte"] != 70 {
		t.Errorf("Expected confidence__gte = 70, got %v", params["confidence__gte"])
	}
	if params["confidence__lte"] != 95 {
		t.Errorf("Expected confidence__lte = 95, got %v", params["confidence__lte"])
	}
}

// TestBuildQueryParamsAllConfidenceFilters tests all confidence filter types
func TestBuildQueryParamsAllConfidenceFilters(t *testing.T) {
	gt, gte, lt, lte := 50, 60, 90, 95

	req := IngestRequest{
		Limit:         1000,
		ConfidenceGt:  &gt,
		ConfidenceGte: &gte,
		ConfidenceLt:  &lt,
		ConfidenceLte: &lte,
	}

	params := buildQueryParams(req, nil, "")

	if params["confidence__gt"] != 50 {
		t.Errorf("Expected confidence__gt = 50, got %v", params["confidence__gt"])
	}
	if params["confidence__gte"] != 60 {
		t.Errorf("Expected confidence__gte = 60, got %v", params["confidence__gte"])
	}
	if params["confidence__lt"] != 90 {
		t.Errorf("Expected confidence__lt = 90, got %v", params["confidence__lt"])
	}
	if params["confidence__lte"] != 95 {
		t.Errorf("Expected confidence__lte = 95, got %v", params["confidence__lte"])
	}
}

// TestBuildQueryParamsNoConfidenceFilters tests that confidence params are omitted when not set
func TestBuildQueryParamsNoConfidenceFilters(t *testing.T) {
	req := IngestRequest{
		Limit: 1000,
	}

	params := buildQueryParams(req, nil, "")

	// Confidence params should not be present
	if _, ok := params["confidence__gt"]; ok {
		t.Error("confidence__gt should not be present when not set")
	}
	if _, ok := params["confidence__gte"]; ok {
		t.Error("confidence__gte should not be present when not set")
	}
	if _, ok := params["confidence__lt"]; ok {
		t.Error("confidence__lt should not be present when not set")
	}
	if _, ok := params["confidence__lte"]; ok {
		t.Error("confidence__lte should not be present when not set")
	}
}

// TestBuildQueryParamsOptionalFields tests buildQueryParams with optional fields
func TestBuildQueryParamsOptionalFields(t *testing.T) {
	req := IngestRequest{
		TrustedCircles: "circle1,circle2",
		FeedID:         "feed123",
		Limit:          500,
	}

	params := buildQueryParams(req, nil, "")

	if params["trustedcircles"] != "circle1,circle2" {
		t.Errorf("Expected trustedcircles = 'circle1,circle2', got %v", params["trustedcircles"])
	}
	if params["feed_id"] != "feed123" {
		t.Errorf("Expected feed_id = 'feed123', got %v", params["feed_id"])
	}
	if params["limit"] != 500 {
		t.Errorf("Expected limit = 500, got %v", params["limit"])
	}
}

// TestBuildQueryParamsDefaultLimit tests buildQueryParams passes through the caller-clamped limit.
// Limit clamping (0→1000, >1000→1000) is the responsibility of handleIngest;
// buildQueryParams trusts the value it receives.
func TestBuildQueryParamsDefaultLimit(t *testing.T) {
	req := IngestRequest{
		Limit: 1000, // Caller (handleIngest) clamps 0 → 1000 before calling buildQueryParams
	}

	params := buildQueryParams(req, nil, "")

	if params["limit"] != 1000 {
		t.Errorf("Expected limit = 1000, got %v", params["limit"])
	}
}

// TestBuildQueryParamsJobUpdateID tests buildQueryParams uses job's update_id
func TestBuildQueryParamsJobUpdateID(t *testing.T) {
	req := IngestRequest{}

	job := &IngestJob{
		Parameters: map[string]interface{}{
			"search_after": "job_stored_67890",
		},
	}

	params := buildQueryParams(req, job, "")

	if params["search_after"] != "job_stored_67890" {
		t.Errorf("Expected search_after from job = 'job_stored_67890', got %v", params["search_after"])
	}
}

// TestBuildQueryParamsUpdateIDGtOverride tests that UpdateIDGt overrides for initial calls only
func TestBuildQueryParamsUpdateIDGtOverride(t *testing.T) {
	// Test 1: Manual override should work for initial calls (no pagination token)
	req := IngestRequest{
		UpdateIDGt: "manual_override_123",
		Limit:      1000,
	}

	job := &IngestJob{
		Parameters: map[string]interface{}{
			"search_after": "job_value_456",
		},
	}

	// Initial call (no pagination token) - manual override SHOULD apply (as search_after)
	params := buildQueryParams(req, job, "")
	if params["search_after"] != "manual_override_123" {
		t.Errorf("Expected search_after = 'manual_override_123' (manual override for initial call), got %v", params["search_after"])
	}

	// Test 2: Pagination call - manual override should NOT apply (matching Python behavior)
	paramsWithPagination := buildQueryParams(req, job, "pagination_token_789")
	if paramsWithPagination["search_after"] != "pagination_token_789" {
		t.Errorf("Expected search_after = 'pagination_token_789' (pagination takes precedence), got %v", paramsWithPagination["search_after"])
	}
}

// TestBuildQueryParamsModifiedTsEveryPage tests that modified_ts filters apply to every page
func TestBuildQueryParamsModifiedTsEveryPage(t *testing.T) {
	req := IngestRequest{
		ModifiedTsGt: "2024-01-01T00:00:00Z",
		ModifiedTsLt: "2024-12-31T23:59:59Z",
		Limit:        1000,
	}

	// Initial call (no pagination token, no job) - filters SHOULD apply
	params := buildQueryParams(req, nil, "")
	if params["modified_ts__gt"] != "2024-01-01T00:00:00Z" {
		t.Errorf("Expected modified_ts__gt for initial call, got %v", params["modified_ts__gt"])
	}
	if params["modified_ts__lt"] != "2024-12-31T23:59:59Z" {
		t.Errorf("Expected modified_ts__lt for initial call, got %v", params["modified_ts__lt"])
	}

	// Pagination call - filters MUST still apply so the result set stays consistent
	paramsWithPagination := buildQueryParams(req, nil, "pagination_token")
	if paramsWithPagination["modified_ts__gt"] != "2024-01-01T00:00:00Z" {
		t.Errorf("Expected modified_ts__gt on pagination call, got %v", paramsWithPagination["modified_ts__gt"])
	}
	if paramsWithPagination["modified_ts__lt"] != "2024-12-31T23:59:59Z" {
		t.Errorf("Expected modified_ts__lt on pagination call, got %v", paramsWithPagination["modified_ts__lt"])
	}
}

// ============================================================================
// TEST MODE Tests
// ============================================================================

// TestTestModeCreateJob tests job creation in TEST_MODE
func TestTestModeCreateJob(t *testing.T) {
	// Set TEST_MODE
	os.Setenv("TEST_MODE", "true")
	defer os.Unsetenv("TEST_MODE")

	logger := slog.Default()
	ctx := context.Background()

	mockStorage := NewMockCustomStorage()
	// No mock functions needed - TEST_MODE should skip API calls

	job, err := createJobWithClient(ctx, mockStorage, nil, "ip", logger)

	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}
	if job == nil {
		t.Fatal("Expected non-nil job")
	}

	// In TEST_MODE, no actual API calls should be made
	if len(mockStorage.PutObjectCalls) != 0 {
		t.Errorf("Expected 0 PutObject calls in TEST_MODE, got %d", len(mockStorage.PutObjectCalls))
	}
}

// TestTestModeUpdateJob tests job update in TEST_MODE
func TestTestModeUpdateJob(t *testing.T) {
	os.Setenv("TEST_MODE", "true")
	defer os.Unsetenv("TEST_MODE")

	logger := slog.Default()
	ctx := context.Background()

	mockStorage := NewMockCustomStorage()

	job := &IngestJob{ID: "test-job", State: JobCompleted}
	err := updateJobWithClient(ctx, mockStorage, job, logger)

	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}

	// In TEST_MODE, no actual API calls should be made
	if len(mockStorage.PutObjectCalls) != 0 {
		t.Errorf("Expected 0 PutObject calls in TEST_MODE, got %d", len(mockStorage.PutObjectCalls))
	}
}

// TestTestModeSaveUpdateID tests save_update_id in TEST_MODE
func TestTestModeSaveUpdateID(t *testing.T) {
	os.Setenv("TEST_MODE", "true")
	defer os.Unsetenv("TEST_MODE")

	logger := slog.Default()
	ctx := context.Background()

	mockStorage := NewMockCustomStorage()

	updateData := &LastUpdateTracker{UpdateID: "12345"}
	err := saveUpdateIDWithClient(ctx, mockStorage, updateData, "ip", logger)

	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}

	// In TEST_MODE, no actual API calls should be made
	if len(mockStorage.PutObjectCalls) != 0 {
		t.Errorf("Expected 0 PutObject calls in TEST_MODE, got %d", len(mockStorage.PutObjectCalls))
	}
}

// TestTestModeGetLastUpdateID tests get_last_update_id in TEST_MODE
func TestTestModeGetLastUpdateID(t *testing.T) {
	os.Setenv("TEST_MODE", "true")
	defer os.Unsetenv("TEST_MODE")

	logger := slog.Default()
	ctx := context.Background()

	mockStorage := NewMockCustomStorage()

	result, err := getLastUpdateIDWithClient(ctx, mockStorage, "ip", logger)

	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}
	if result != nil {
		t.Error("Expected nil result in TEST_MODE")
	}

	// In TEST_MODE, no actual API calls should be made
	if len(mockStorage.GetObjectCalls) != 0 {
		t.Errorf("Expected 0 GetObject calls in TEST_MODE, got %d", len(mockStorage.GetObjectCalls))
	}
}

// TestTestModeClearUpdateIDForType tests clear_update_id_for_type in TEST_MODE
func TestTestModeClearUpdateIDForType(t *testing.T) {
	os.Setenv("TEST_MODE", "true")
	defer os.Unsetenv("TEST_MODE")

	logger := slog.Default()
	ctx := context.Background()

	mockStorage := NewMockCustomStorage()

	err := clearUpdateIDForTypeWithClient(ctx, mockStorage, "ip", logger)

	if err != nil {
		t.Fatalf("Unexpected error: %v", err)
	}

	// In TEST_MODE, no actual API calls should be made
	if len(mockStorage.DeleteObjectCalls) != 0 {
		t.Errorf("Expected 0 DeleteObject calls in TEST_MODE, got %d", len(mockStorage.DeleteObjectCalls))
	}
}

// TestTestModeClearCollectionData tests clear_collection_data in TEST_MODE
func TestTestModeClearCollectionData(t *testing.T) {
	os.Setenv("TEST_MODE", "true")
	defer os.Unsetenv("TEST_MODE")

	logger := slog.Default()
	ctx := context.Background()

	mockStorage := NewMockCustomStorage()

	clearCollectionDataWithClient(ctx, mockStorage, logger)

	// In TEST_MODE, no actual API calls should be made
	if len(mockStorage.DeleteObjectCalls) != 0 {
		t.Errorf("Expected 0 DeleteObject calls in TEST_MODE, got %d", len(mockStorage.DeleteObjectCalls))
	}
}

// ============================================================================
// Additional Error Handling Tests
// ============================================================================

// TestExtractNextTokenMalformedURL tests extract_next_token with malformed URL
func TestExtractNextTokenMalformedURL(t *testing.T) {
	logger := slog.Default()

	// URL without recognized parameters should fallback to last IOC
	meta := map[string]interface{}{
		"next": "https://api.example.com/v1/intelligence/?unknown_param=xyz&limit=1000",
	}
	iocs := []IOC{{UpdateID: "fallback_123"}}

	result := extractNextToken(meta, iocs, logger)

	if result != "fallback_123" {
		t.Errorf("Expected 'fallback_123', got %q", result)
	}
}

// TestExtractNextTokenSearchAfterPriority tests search_after has priority
func TestExtractNextTokenSearchAfterPriority(t *testing.T) {
	logger := slog.Default()

	// When both search_after and update_id__gt present, search_after wins
	meta := map[string]interface{}{
		"next": "https://api.example.com/v1/intelligence/?search_after=12345&update_id__gt=67890&limit=1000",
	}
	iocs := []IOC{{UpdateID: "999"}}

	result := extractNextToken(meta, iocs, logger)

	if result != "12345" {
		t.Errorf("Expected '12345' (search_after), got %q", result)
	}
}

func TestProcessIOCsToCSV_SingleIPWritesHeaderAndRow(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	tempDir := t.TempDir()

	iocs := []IOC{{IType: "ip", IP: "1.2.3.4", Confidence: float64(90), ThreatType: "malware", Source: "test",
		Meta: IOCMeta{Severity: "high"}, Tags: []map[string]string{{"name": "c2"}}, ExpirationTs: "2099-01-01"}}

	csvFiles, stats, err := processIOCsToCSV(iocs, tempDir, map[string]bool{}, logger)
	if err != nil {
		t.Fatalf("processIOCsToCSV failed: %v", err)
	}
	wantPath := filepath.Join(tempDir, "anomali_threatstream_ip.csv")
	if len(csvFiles) != 1 || csvFiles[0] != wantPath {
		t.Fatalf("csvFiles = %v, want [%s]", csvFiles, wantPath)
	}
	if stats.FilesWithNewData != 1 || stats.TotalNewIOCs != 1 {
		t.Errorf("stats = %+v, want 1 file and 1 IOC", stats)
	}

	f, err := os.Open(wantPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rows, err := csv.NewReader(f).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	want := [][]string{
		iocTypeMappings["ip"].Columns,
		{"1.2.3.4", "90", "malware", "high", "test", "c2", "2099-01-01"},
	}
	if !reflect.DeepEqual(rows, want) {
		t.Errorf("CSV rows =\n  %v\nwant\n  %v", rows, want)
	}
}

// TestNormalizeIOCType_AllVariants tests all IOC type normalization variants
func TestNormalizeIOCType_AllVariants(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		// Standard types
		{"ip", "ip"},
		{"domain", "domain"},
		{"url", "url"},
		{"email", "email"},
		{"hash_md5", "hash_md5"},
		{"hash_sha1", "hash_sha1"},
		{"hash_sha256", "hash_sha256"},
		// Malware variants
		{"mal_ip", "ip"},
		{"mal_domain", "domain"},
		{"mal_url", "url"},
		{"mal_email", "email"},
		{"mal_md5", "hash_md5"},
		{"mal_sha1", "hash_sha1"},
		{"mal_sha256", "hash_sha256"},
		// C2 variants
		{"c2_ip", "ip"},
		{"c2_domain", "domain"},
		// APT variants
		{"apt_ip", "ip"},
		{"apt_domain", "domain"},
		{"apt_url", "url"},
		{"apt_email", "email"},
		{"apt_md5", "hash_md5"},
		{"apt_sha1", "hash_sha1"},
		{"apt_sha256", "hash_sha256"},
		// Compromised variants
		{"compromised_email", "email"},
		// Unknown
		{"unknown", ""},
		{"", ""},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			result := normalizeIOCType(tt.input)
			if result != tt.expected {
				t.Errorf("normalizeIOCType(%q) = %q, expected %q", tt.input, result, tt.expected)
			}
		})
	}
}

// TestMapToIOC_Confidence checks that confidence passes through as Anomali sent it,
// since toString formats it later for the CSV.
func TestMapToIOC_Confidence(t *testing.T) {
	tests := []struct {
		name       string
		confidence interface{}
		wantCSV    string
	}{
		{"int confidence", 90, "90"},
		{"float confidence", float64(85.5), "85.5"},
		{"whole float from JSON", float64(75), "75"},
		{"string confidence", "75", "75"},
		{"nil confidence", nil, ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ioc := mapToIOC(map[string]interface{}{"itype": "ip", "ip": "1.2.3.4", "confidence": tt.confidence})
			if !reflect.DeepEqual(ioc.Confidence, tt.confidence) {
				t.Errorf("Confidence = %#v, want %#v", ioc.Confidence, tt.confidence)
			}
			if got := toString(ioc.Confidence); got != tt.wantCSV {
				t.Errorf("CSV confidence = %q, want %q", got, tt.wantCSV)
			}
		})
	}

	// A missing confidence key leaves the field nil rather than setting a zero value.
	if ioc := mapToIOC(map[string]interface{}{"itype": "ip"}); ioc.Confidence != nil {
		t.Errorf("missing confidence should stay nil, got %#v", ioc.Confidence)
	}
}

func TestMapToIOC_TagsKeepOnlyStringValues(t *testing.T) {
	ioc := mapToIOC(map[string]interface{}{
		"tags": []interface{}{
			map[string]interface{}{"name": "botnet", "id": float64(3)},
			"not a tag map",
		},
	})
	want := []map[string]string{{"name": "botnet"}}
	if !reflect.DeepEqual(ioc.Tags, want) {
		t.Errorf("Tags = %#v, want %#v", ioc.Tags, want)
	}
}

// TestProcessIOCsToCSV_BatchProcessing tests batch processing in CSV writing
func TestProcessIOCsToCSV_BatchProcessing(t *testing.T) {
	logger := slog.Default()
	tempDir := t.TempDir()

	// Create many IOCs to trigger batch processing
	iocs := make([]IOC, 100)
	for i := 0; i < 100; i++ {
		iocs[i] = IOC{
			IType:      "ip",
			IP:         fmt.Sprintf("1.2.3.%d", i%256),
			Confidence: 90,
		}
	}

	existingFiles := make(map[string]bool)

	csvFiles, stats, err := processIOCsToCSV(iocs, tempDir, existingFiles, logger)
	if err != nil {
		t.Fatalf("processIOCsToCSV failed: %v", err)
	}

	if len(csvFiles) != 1 {
		t.Errorf("Expected 1 CSV file, got %d", len(csvFiles))
	}

	// Verify all unique IPs were written (256 unique IPs possible, but we have 100 IOCs)
	// Some will be duplicates due to mod 256
	if stats.TotalNewIOCs != 100 {
		t.Errorf("Expected TotalNewIOCs=100, got %d", stats.TotalNewIOCs)
	}
}

// TestBuildQueryParamsWithModifiedTs tests modified_ts parameters
func TestBuildQueryParamsWithModifiedTs(t *testing.T) {
	req := IngestRequest{
		ModifiedTsGt: "2024-01-01T00:00:00Z",
		ModifiedTsLt: "2024-12-31T23:59:59Z",
		Limit:        1000,
	}

	params := buildQueryParams(req, nil, "")

	// Verify modified_ts parameters are included (matching Python implementation)
	if params["modified_ts__gt"] != "2024-01-01T00:00:00Z" {
		t.Errorf("Expected modified_ts__gt = '2024-01-01T00:00:00Z', got %v", params["modified_ts__gt"])
	}
	if params["modified_ts__lt"] != "2024-12-31T23:59:59Z" {
		t.Errorf("Expected modified_ts__lt = '2024-12-31T23:59:59Z', got %v", params["modified_ts__lt"])
	}
	if params["limit"] != 1000 {
		t.Errorf("Expected limit = 1000, got %v", params["limit"])
	}
}

// TestBuildQueryParamsNoModifiedTs tests that modified_ts params are omitted when not set
func TestBuildQueryParamsNoModifiedTs(t *testing.T) {
	req := IngestRequest{
		Limit: 1000,
	}

	params := buildQueryParams(req, nil, "")

	// modified_ts params should not be present when not set
	if _, ok := params["modified_ts__gt"]; ok {
		t.Error("modified_ts__gt should not be present when not set")
	}
	if _, ok := params["modified_ts__lt"]; ok {
		t.Error("modified_ts__lt should not be present when not set")
	}
}

// TestParse207Response tests parsing of 207 Multi-Status API responses
func TestParse207Response(t *testing.T) {
	logger := slog.Default()

	tests := []struct {
		name         string
		responseBody string
		expectError  bool
		expectedIOCs int
	}{
		{
			name: "valid Falcon API response with resources",
			responseBody: `{
				"resources": [
					{
						"body": {
							"objects": [
								{"itype": "ip", "ip": "1.2.3.4", "confidence": 90},
								{"itype": "ip", "ip": "5.6.7.8", "confidence": 85}
							],
							"meta": {
								"total_count": 2,
								"next": "https://api.example.com/next"
							}
						}
					}
				]
			}`,
			expectError:  false,
			expectedIOCs: 2,
		},
		{
			name: "direct objects at top level",
			responseBody: `{
				"objects": [
					{"itype": "domain", "value": "evil.com", "confidence": 80}
				],
				"meta": {
					"total_count": 1
				}
			}`,
			expectError:  false,
			expectedIOCs: 1,
		},
		{
			name: "response with errors",
			responseBody: `{
				"resources": [],
				"errors": [
					{"code": 429, "message": "Rate limited"}
				]
			}`,
			expectError:  false,
			expectedIOCs: 0,
		},
		{
			name:         "empty response body",
			responseBody: ``,
			expectError:  false,
			expectedIOCs: 0,
		},
		{
			name:         "invalid JSON",
			responseBody: `{invalid json`,
			expectError:  true,
			expectedIOCs: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Create a mock API error with response body
			apiErr := &runtime.APIError{
				Code:          207,
				OperationName: "test",
				Response:      strings.NewReader(tt.responseBody),
			}

			iocs, meta, err := parse207Response(apiErr, logger)

			if tt.expectError {
				if err == nil {
					t.Error("Expected error but got none")
				}
				return
			}

			if err != nil {
				t.Fatalf("Unexpected error: %v", err)
			}

			if len(iocs) != tt.expectedIOCs {
				t.Errorf("Expected %d IOCs, got %d", tt.expectedIOCs, len(iocs))
			}

			// meta should always be non-nil
			if meta == nil {
				t.Error("Expected non-nil meta")
			}
		})
	}
}

// TestParse207ResponseNilBody tests parse207Response with nil response body
func TestParse207ResponseNilBody(t *testing.T) {
	logger := slog.Default()

	apiErr := &runtime.APIError{
		Code:          207,
		OperationName: "test",
		Response:      nil,
	}

	_, _, err := parse207Response(apiErr, logger)

	if err == nil {
		t.Error("Expected error for nil response body")
	}
}

// TestCommaSeparatedTypesError tests that comma-separated types are rejected
func TestCommaSeparatedTypesError(t *testing.T) {
	// Validation runs before any API call, so no Falcon client is needed.
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	resp := handleIngest(context.Background(), fdk.RequestOf[IngestRequest]{Body: IngestRequest{Type: "ip,domain"}}, logger)

	if resp.Code != http.StatusBadRequest {
		t.Fatalf("Code = %d, want 400", resp.Code)
	}
	if len(resp.Errors) != 1 || !strings.Contains(resp.Errors[0].Message, "Comma-delimited types not supported") {
		t.Errorf("Errors = %+v, want the comma-delimited types message", resp.Errors)
	}
}

// TestProcessIOCsToCSV_ServerSideDedup tests that when existing_files contains a filename,
// only new rows are written to CSV (server-side dedup handles existing rows)
func TestProcessIOCsToCSV_ServerSideDedup(t *testing.T) {
	logger := slog.Default()
	tempDir := t.TempDir()

	// Mark file as existing on NGSIEM
	existingFiles := map[string]bool{
		"anomali_threatstream_ip.csv": true,
	}

	// New IOCs to write
	iocs := []IOC{
		{
			IType:        "ip",
			IP:           "5.6.7.8",
			Confidence:   85,
			ThreatType:   "botnet",
			Meta:         IOCMeta{Severity: "medium"},
			Source:       "test2",
			Tags:         nil,
			ExpirationTs: "",
		},
	}

	csvFiles, stats, err := processIOCsToCSV(iocs, tempDir, existingFiles, logger)
	if err != nil {
		t.Fatalf("processIOCsToCSV failed: %v", err)
	}

	if len(csvFiles) != 1 {
		t.Fatalf("Expected 1 CSV file, got %d", len(csvFiles))
	}

	// Read the CSV and verify only new rows are written
	file, err := os.Open(csvFiles[0])
	if err != nil {
		t.Fatalf("Failed to open CSV file: %v", err)
	}
	defer file.Close()

	reader := csv.NewReader(file)
	records, err := reader.ReadAll()
	if err != nil {
		t.Fatalf("Failed to read CSV: %v", err)
	}

	// Header + 1 data row = 2 records total
	if len(records) != 2 {
		t.Errorf("Expected 2 records (header + 1 row), got %d", len(records))
	}

	// Verify header
	if records[0][0] != "destination.ip" {
		t.Errorf("Expected header 'destination.ip', got '%s'", records[0][0])
	}

	// Verify only new row is present
	if records[1][0] != "5.6.7.8" {
		t.Errorf("Expected IP '5.6.7.8', got '%s'", records[1][0])
	}

	if stats.FilesWithNewData != 1 {
		t.Errorf("Expected FilesWithNewData=1, got %d", stats.FilesWithNewData)
	}
}

// TestProcessIOCsToCSV_ExistingFileWritesOnlyNewRows verifies that even when a file exists
// on NGSIEM, we only write new rows to the local CSV (no merge with existing data)
func TestProcessIOCsToCSV_ExistingFileWritesOnlyNewRows(t *testing.T) {
	logger := slog.Default()
	tempDir := t.TempDir()

	existingFiles := map[string]bool{
		"anomali_threatstream_ip.csv": true,
	}

	iocs := []IOC{
		{IType: "ip", IP: "1.2.3.4", Confidence: 90, ThreatType: "c2", Source: "test", ExpirationTs: "2024-12-31"},
		{IType: "ip", IP: "9.10.11.12", Confidence: 80, ThreatType: "malware", Source: "test", ExpirationTs: ""},
	}

	csvFiles, _, err := processIOCsToCSV(iocs, tempDir, existingFiles, logger)
	if err != nil {
		t.Fatalf("processIOCsToCSV failed: %v", err)
	}

	content, err := os.ReadFile(csvFiles[0])
	if err != nil {
		t.Fatalf("Failed to read CSV file: %v", err)
	}

	contentStr := string(content)

	// Only new IOCs should be present (no existing data merged in)
	if !strings.Contains(contentStr, "1.2.3.4") {
		t.Error("CSV missing new IP '1.2.3.4'")
	}
	if !strings.Contains(contentStr, "9.10.11.12") {
		t.Error("CSV missing new IP '9.10.11.12'")
	}

	// Count data rows (excluding header)
	lines := strings.Split(strings.TrimSpace(contentStr), "\n")
	if len(lines) != 3 { // header + 2 data rows
		t.Errorf("Expected 3 lines (header + 2 rows), got %d", len(lines))
	}
}

// TestBuildQueryParamsWithSeverityFilter tests severity filter in query params
func TestBuildQueryParamsWithSeverityFilter(t *testing.T) {
	req := IngestRequest{
		Severity: "high",
		Limit:    1000,
	}
	params := buildQueryParams(req, nil, "")

	if params["meta.severity"] != "high" {
		t.Errorf("Expected meta.severity='high', got '%v'", params["meta.severity"])
	}
}

// TestBuildQueryParamsNoSeverityFilter tests absence of severity filter
func TestBuildQueryParamsNoSeverityFilter(t *testing.T) {
	req := IngestRequest{Limit: 1000}
	params := buildQueryParams(req, nil, "")

	if _, exists := params["meta.severity"]; exists {
		t.Error("meta.severity should not be present when not specified")
	}
}

// TestBuildQueryParamsPartialConfidenceFilters tests partial confidence filter combinations
func TestBuildQueryParamsPartialConfidenceFilters(t *testing.T) {
	gte := 50
	req := IngestRequest{
		ConfidenceGte: &gte,
		Limit:         1000,
	}
	params := buildQueryParams(req, nil, "")

	if params["confidence__gte"] != 50 {
		t.Errorf("Expected confidence__gte=50, got %v", params["confidence__gte"])
	}
	if _, exists := params["confidence__gt"]; exists {
		t.Error("confidence__gt should not be present")
	}
	if _, exists := params["confidence__lte"]; exists {
		t.Error("confidence__lte should not be present")
	}
	if _, exists := params["confidence__lt"]; exists {
		t.Error("confidence__lt should not be present")
	}
}

// TestBuildQueryParamsNoJobNoUpdate tests query params with fresh start (no job, no update)
func TestBuildQueryParamsNoJobNoUpdate(t *testing.T) {
	req := IngestRequest{
		Status: "active",
		Type:   "ip",
		Limit:  500,
	}
	params := buildQueryParams(req, nil, "")

	if params["status"] != "active" {
		t.Errorf("Expected status='active', got '%v'", params["status"])
	}
	if params["type"] != "ip" {
		t.Errorf("Expected type='ip', got '%v'", params["type"])
	}
	if params["limit"] != 500 {
		t.Errorf("Expected limit=500, got %v", params["limit"])
	}
	// No search_after should be set for fresh start
	if _, exists := params["search_after"]; exists {
		t.Error("search_after should not be present for fresh start")
	}
}

// TestBuildQueryParamsJobFallbackToSearchAfter tests job parameter fallback logic
func TestBuildQueryParamsJobFallbackToSearchAfter(t *testing.T) {
	// Job with search_after in parameters
	job := &IngestJob{
		Parameters: map[string]interface{}{
			"search_after": "12345",
		},
	}
	req := IngestRequest{Limit: 1000}
	params := buildQueryParams(req, job, "")

	if params["search_after"] != "12345" {
		t.Errorf("Expected search_after='12345', got '%v'", params["search_after"])
	}
}

// TestBuildQueryParamsJobFallbackLegacyUpdateIDGt tests legacy update_id__gt fallback
func TestBuildQueryParamsJobFallbackLegacyUpdateIDGt(t *testing.T) {
	// Job with legacy update_id__gt
	job := &IngestJob{
		Parameters: map[string]interface{}{
			"update_id__gt": "98765",
		},
	}
	req := IngestRequest{Limit: 1000}
	params := buildQueryParams(req, job, "")

	// Should fallback to using update_id__gt as search_after
	if params["search_after"] != "98765" {
		t.Errorf("Expected search_after='98765' (from legacy update_id__gt), got '%v'", params["search_after"])
	}
}

// TestBuildQueryParamsHashTypeMapping tests that hash subtypes are mapped to "hash" for API
func TestBuildQueryParamsHashTypeMapping(t *testing.T) {
	for _, hashType := range []string{"md5", "sha1", "sha256"} {
		req := IngestRequest{Type: hashType, Limit: 1000}
		params := buildQueryParams(req, nil, "")

		if params["type"] != "hash" {
			t.Errorf("For type=%s, expected API type='hash', got '%v'", hashType, params["type"])
		}
	}
}

// TestBuildQueryParamsWithIType tests itype filter parameter
func TestBuildQueryParamsWithIType(t *testing.T) {
	req := IngestRequest{
		IType: "bot_ip",
		Limit: 1000,
	}
	params := buildQueryParams(req, nil, "")

	if params["itype"] != "bot_ip" {
		t.Errorf("Expected itype='bot_ip', got '%v'", params["itype"])
	}
}

// TestBuildQueryParamsWithTLP tests TLP filter parameter
func TestBuildQueryParamsWithTLP(t *testing.T) {
	req := IngestRequest{
		TLP:   "amber",
		Limit: 1000,
	}
	params := buildQueryParams(req, nil, "")

	if params["tlp"] != "amber" {
		t.Errorf("Expected tlp='amber', got '%v'", params["tlp"])
	}
}

// TestBuildQueryParamsWithValueContains tests value__contains filter parameter
func TestBuildQueryParamsWithValueContains(t *testing.T) {
	req := IngestRequest{
		ValueContains: "malware",
		Limit:         1000,
	}
	params := buildQueryParams(req, nil, "")

	if params["value__contains"] != "malware" {
		t.Errorf("Expected value__contains='malware', got '%v'", params["value__contains"])
	}
}

// TestBuildQueryParamsWithValueStartsWith tests value__startswith filter parameter
func TestBuildQueryParamsWithValueStartsWith(t *testing.T) {
	req := IngestRequest{
		ValueStartsWith: "192.168",
		Limit:           1000,
	}
	params := buildQueryParams(req, nil, "")

	if params["value__startswith"] != "192.168" {
		t.Errorf("Expected value__startswith='192.168', got '%v'", params["value__startswith"])
	}
}

// TestBuildQueryParamsWithTagsName tests tags.name filter parameter
func TestBuildQueryParamsWithTagsName(t *testing.T) {
	req := IngestRequest{
		TagsName: "apt",
		Limit:    1000,
	}
	params := buildQueryParams(req, nil, "")

	if params["tags.name"] != "apt" {
		t.Errorf("Expected tags.name='apt', got '%v'", params["tags.name"])
	}
}

// TestBuildQueryParamsWithSearchFilter tests search_filter parameter
func TestBuildQueryParamsWithSearchFilter(t *testing.T) {
	sf := 42
	req := IngestRequest{
		SearchFilter: &sf,
		Limit:        1000,
	}
	params := buildQueryParams(req, nil, "")

	if params["search_filter"] != 42 {
		t.Errorf("Expected search_filter=42, got '%v'", params["search_filter"])
	}
}

// TestBuildQueryParamsWithAdvancedQuery tests q (advanced query) parameter
func TestBuildQueryParamsWithAdvancedQuery(t *testing.T) {
	req := IngestRequest{
		Q:     "status=active AND confidence>=80",
		Limit: 1000,
	}
	params := buildQueryParams(req, nil, "")

	if params["q"] != "status=active AND confidence>=80" {
		t.Errorf("Expected q='status=active AND confidence>=80', got '%v'", params["q"])
	}
}

// TestBuildQueryParamsAllNewFilters tests all new filter parameters together
func TestBuildQueryParamsAllNewFilters(t *testing.T) {
	sf := 99
	req := IngestRequest{
		IType:           "mal_domain",
		TLP:             "red",
		ValueContains:   "evil",
		ValueStartsWith: "10.",
		TagsName:        "ransomware",
		SearchFilter:    &sf,
		Q:               "threat_type=malware",
		Limit:           1000,
	}
	params := buildQueryParams(req, nil, "")

	if params["itype"] != "mal_domain" {
		t.Errorf("Expected itype='mal_domain', got '%v'", params["itype"])
	}
	if params["tlp"] != "red" {
		t.Errorf("Expected tlp='red', got '%v'", params["tlp"])
	}
	if params["value__contains"] != "evil" {
		t.Errorf("Expected value__contains='evil', got '%v'", params["value__contains"])
	}
	if params["value__startswith"] != "10." {
		t.Errorf("Expected value__startswith='10.', got '%v'", params["value__startswith"])
	}
	if params["tags.name"] != "ransomware" {
		t.Errorf("Expected tags.name='ransomware', got '%v'", params["tags.name"])
	}
	if params["search_filter"] != 99 {
		t.Errorf("Expected search_filter=99, got '%v'", params["search_filter"])
	}
	if params["q"] != "threat_type=malware" {
		t.Errorf("Expected q='threat_type=malware', got '%v'", params["q"])
	}
}

// TestBuildQueryParamsNoNewFilters tests absence of new filter parameters when not set
func TestBuildQueryParamsNoNewFilters(t *testing.T) {
	req := IngestRequest{Limit: 1000}
	params := buildQueryParams(req, nil, "")

	for _, key := range []string{"itype", "tlp", "value__contains", "value__startswith", "tags.name", "search_filter", "q"} {
		if _, exists := params[key]; exists {
			t.Errorf("%s should not be present when not specified", key)
		}
	}
}

// TestExtractNextTokenVariations tests various meta field formats for next token extraction
func TestExtractNextTokenVariations(t *testing.T) {
	logger := slog.Default()
	iocs := []IOC{{UpdateID: "999"}}

	tests := []struct {
		name     string
		meta     map[string]interface{}
		expected string
	}{
		{
			name:     "search_after in URL",
			meta:     map[string]interface{}{"next": "https://api.example.com/v2/intelligence?search_after=abc123"},
			expected: "abc123",
		},
		{
			name:     "update_id__gt in URL",
			meta:     map[string]interface{}{"next": "https://api.example.com/v2/intelligence?update_id__gt=456"},
			expected: "456",
		},
		{
			name:     "from_update_id in URL",
			meta:     map[string]interface{}{"next": "https://api.example.com/v2/intelligence?from_update_id=789"},
			expected: "789",
		},
		{
			name:     "nil meta",
			meta:     nil,
			expected: "",
		},
		{
			name:     "empty next",
			meta:     map[string]interface{}{"next": ""},
			expected: "",
		},
		{
			name:     "no recognized params falls back to last IOC update_id",
			meta:     map[string]interface{}{"next": "https://api.example.com/v2/intelligence?limit=100"},
			expected: "999",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := extractNextToken(tt.meta, iocs, logger)
			if result != tt.expected {
				t.Errorf("extractNextToken() = %q, want %q", result, tt.expected)
			}
		})
	}
}

// recordingCustomStorage records DeleteObject calls on the real Falcon client's
// CustomStorage service, so checkAndClearMissingTypes can be tested as written.
type recordingCustomStorage struct {
	custom_storage.ClientService
	deleted []string
}

func (m *recordingCustomStorage) DeleteObject(params *custom_storage.DeleteObjectParams, opts ...custom_storage.ClientOption) (*custom_storage.DeleteObjectOK, error) {
	if params.CollectionName != CollectionUpdateTracker {
		return nil, fmt.Errorf("unexpected collection %q", params.CollectionName)
	}
	m.deleted = append(m.deleted, params.ObjectKey)
	return &custom_storage.DeleteObjectOK{}, nil
}

func allLookupFiles() map[string]bool {
	files := map[string]bool{}
	for iocType := range iocTypeMappings {
		files[fmt.Sprintf("anomali_threatstream_%s.csv", iocType)] = true
	}
	return files
}

// TestCheckAndClearMissingTypesWithAllPresent tests that nothing is cleared when all files exist
func TestCheckAndClearMissingTypesWithAllPresent(t *testing.T) {
	storage := &recordingCustomStorage{}
	falconClient := &client.CrowdStrikeAPISpecification{CustomStorage: storage}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	if checkAndClearMissingTypes(context.Background(), falconClient, allLookupFiles(), logger) {
		t.Error("Expected shouldStartFresh=false when all files are present")
	}
	if len(storage.deleted) != 0 {
		t.Errorf("Expected no update_ids cleared, got %v", storage.deleted)
	}
}

// TestCheckAndClearMissingTypesWithMissing tests that each missing type's update_id is cleared
func TestCheckAndClearMissingTypesWithMissing(t *testing.T) {
	storage := &recordingCustomStorage{}
	falconClient := &client.CrowdStrikeAPISpecification{CustomStorage: storage}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	// ip and hash_md5 files exist; domain, url, email, hash_sha1, and hash_sha256 are missing.
	existing := map[string]bool{
		"anomali_threatstream_ip.csv":       true,
		"anomali_threatstream_hash_md5.csv": true,
	}
	if checkAndClearMissingTypes(context.Background(), falconClient, existing, logger) {
		t.Error("Expected shouldStartFresh=false")
	}

	got := map[string]int{}
	for _, key := range storage.deleted {
		got[key]++
	}
	// Hash types share one tracker key, so the two missing hash files both clear last_update_hash.
	want := map[string]int{
		"last_update_domain": 1,
		"last_update_url":    1,
		"last_update_email":  1,
		"last_update_hash":   2,
		"last_update":        1, // the main key is cleared too, for a fresh start
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("cleared keys = %v, want %v", got, want)
	}
}

// TestIOCTypeMappingsCompleteness verifies all expected IOC types have valid mappings
func TestIOCTypeMappingsCompleteness(t *testing.T) {
	expectedTypes := []string{"ip", "domain", "url", "email", "hash_md5", "hash_sha1", "hash_sha256"}

	for _, typeName := range expectedTypes {
		mapping, ok := iocTypeMappings[typeName]
		if !ok {
			t.Errorf("Missing IOC type mapping for: %s", typeName)
			continue
		}

		if len(mapping.Columns) != 7 {
			t.Errorf("Type %s: expected 7 columns, got %d", typeName, len(mapping.Columns))
		}

		if mapping.PrimaryField == "" {
			t.Errorf("Type %s: PrimaryField is empty", typeName)
		}

		// Primary column (first column) should differ by type
		if mapping.Columns[0] == "" {
			t.Errorf("Type %s: first column is empty", typeName)
		}

		// Common columns should be present (after primary)
		commonCols := []string{"confidence", "threat_type", "severity", "source", "tags", "expiration_ts"}
		for i, col := range commonCols {
			if mapping.Columns[i+1] != col {
				t.Errorf("Type %s: column %d expected '%s', got '%s'", typeName, i+1, col, mapping.Columns[i+1])
			}
		}
	}
}

// TestProcessIOCsToCSV_NewFileNoExisting verifies behavior when no existing file exists
func TestProcessIOCsToCSV_NewFileNoExisting(t *testing.T) {
	logger := slog.Default()
	tempDir := t.TempDir()

	// Empty existing files - everything is new
	existingFiles := make(map[string]bool)

	iocs := []IOC{
		{IType: "ip", IP: "1.2.3.4", Confidence: 90, ThreatType: "c2",
			Meta: IOCMeta{Severity: "high"}, Source: "feed1", ExpirationTs: "2025-01-01"},
	}

	csvFiles, stats, err := processIOCsToCSV(iocs, tempDir, existingFiles, logger)
	if err != nil {
		t.Fatalf("processIOCsToCSV failed: %v", err)
	}

	if len(csvFiles) != 1 {
		t.Fatalf("Expected 1 CSV file, got %d", len(csvFiles))
	}

	// Verify file contents
	file, err := os.Open(csvFiles[0])
	if err != nil {
		t.Fatalf("Failed to open CSV: %v", err)
	}
	defer file.Close()

	reader := csv.NewReader(file)
	records, err := reader.ReadAll()
	if err != nil {
		t.Fatalf("Failed to read CSV: %v", err)
	}

	// Header + 1 data row
	if len(records) != 2 {
		t.Errorf("Expected 2 records, got %d", len(records))
	}

	// Verify all columns are populated
	row := records[1]
	if row[0] != "1.2.3.4" {
		t.Errorf("Expected IP='1.2.3.4', got '%s'", row[0])
	}
	if row[1] != "90" {
		t.Errorf("Expected confidence='90', got '%s'", row[1])
	}
	if row[2] != "c2" {
		t.Errorf("Expected threat_type='c2', got '%s'", row[2])
	}
	if row[3] != "high" {
		t.Errorf("Expected severity='high', got '%s'", row[3])
	}
	if row[4] != "feed1" {
		t.Errorf("Expected source='feed1', got '%s'", row[4])
	}

	if stats.FilesWithNewData != 1 {
		t.Errorf("Expected FilesWithNewData=1, got %d", stats.FilesWithNewData)
	}
}

// TestProcessIOCsToCSV_IntraFileDedupNewRows tests that duplicate IOCs within the same batch
// are deduplicated (later entries win) before writing
func TestProcessIOCsToCSV_IntraFileDedupNewRows(t *testing.T) {
	logger := slog.Default()
	tempDir := t.TempDir()
	existingFiles := make(map[string]bool)

	// Two IOCs with same primary key - later one should win
	iocs := []IOC{
		{IType: "ip", IP: "1.2.3.4", Confidence: 50, ThreatType: "suspicious", Source: "old"},
		{IType: "ip", IP: "1.2.3.4", Confidence: 95, ThreatType: "c2", Source: "new"},
	}

	csvFiles, _, err := processIOCsToCSV(iocs, tempDir, existingFiles, logger)
	if err != nil {
		t.Fatalf("processIOCsToCSV failed: %v", err)
	}

	content, err := os.ReadFile(csvFiles[0])
	if err != nil {
		t.Fatalf("Failed to read CSV: %v", err)
	}

	contentStr := string(content)
	lines := strings.Split(strings.TrimSpace(contentStr), "\n")

	// Header + 1 deduplicated row = 2 lines
	if len(lines) != 2 {
		t.Errorf("Expected 2 lines (dedup), got %d", len(lines))
	}

	// Later entry (confidence=95) should win
	if !strings.Contains(contentStr, "95") {
		t.Error("Expected confidence=95 (later entry wins)")
	}
	if strings.Contains(contentStr, "\"50\"") {
		t.Error("Should NOT contain old confidence=50")
	}
}

// TestGetLastUpdateIDWithErrorResponse tests get_last_update_id behavior on non-404 errors
func TestGetLastUpdateIDWithErrorResponse(t *testing.T) {
	// Non-404 API error should propagate
	mockStorage := &mockCustomStorage{
		getError: &runtime.APIError{Code: 500, OperationName: "GetObject"},
	}

	_, err := getLastUpdateIDWithClient(context.Background(), mockStorage, "ip", slog.Default())
	if err == nil {
		t.Error("Expected error for 500 response")
	}
}

// TestSaveUpdateIDWithError tests save_update_id error propagation
func TestSaveUpdateIDWithError(t *testing.T) {
	mockStorage := &mockCustomStorage{
		putError: fmt.Errorf("connection refused"),
	}

	updateData := &LastUpdateTracker{
		UpdateID: "12345",
	}

	err := saveUpdateIDWithClient(context.Background(), mockStorage, updateData, "ip", slog.Default())
	if err == nil {
		t.Error("Expected error to propagate")
	}
}

// mockCustomStorage implements CustomStorageClient for testing
type mockCustomStorage struct {
	getError        error
	getResponse     *custom_storage.GetObjectOK
	putError        error
	putResponse     *custom_storage.PutObjectOK
	deleteResponses map[string]error
	deleteCount     int
}

func (m *mockCustomStorage) GetObject(params *custom_storage.GetObjectParams, writer io.Writer, opts ...custom_storage.ClientOption) (*custom_storage.GetObjectOK, error) {
	if m.getError != nil {
		return nil, m.getError
	}
	return m.getResponse, nil
}

func (m *mockCustomStorage) PutObject(params *custom_storage.PutObjectParams, opts ...custom_storage.ClientOption) (*custom_storage.PutObjectOK, error) {
	if m.putError != nil {
		return nil, m.putError
	}
	if m.putResponse != nil {
		return m.putResponse, nil
	}
	return &custom_storage.PutObjectOK{}, nil
}

func (m *mockCustomStorage) DeleteObject(params *custom_storage.DeleteObjectParams, opts ...custom_storage.ClientOption) (*custom_storage.DeleteObjectOK, error) {
	m.deleteCount++
	if err, exists := m.deleteResponses[params.ObjectKey]; exists {
		return nil, err
	}
	return &custom_storage.DeleteObjectOK{}, nil
}

// TestExtractNextTokenMalformedURL tests graceful handling of malformed URLs in meta.next
func TestExtractNextTokenMalformedURL2(t *testing.T) {
	logger := slog.Default()
	iocs := []IOC{{UpdateID: "fallback123"}}

	meta := map[string]interface{}{
		"next": "not://a valid\nurl that can be parsed",
	}

	result := extractNextToken(meta, iocs, logger)
	// Should fallback to last IOC's update_id when URL parsing fails
	if result != "fallback123" {
		t.Errorf("Expected fallback to 'fallback123', got '%s'", result)
	}
}

// TestNoIOCsReturnsNoNextToken tests that empty IOC list returns no next token
func TestNoIOCsReturnsNoNextToken(t *testing.T) {
	logger := slog.Default()

	meta := map[string]interface{}{"next": "https://api.example.com?search_after=123"}

	// No IOCs means no pagination needed
	result := extractNextToken(meta, nil, logger)
	if result != "" {
		t.Errorf("Expected empty string for nil IOCs, got '%s'", result)
	}

	result = extractNextToken(meta, []IOC{}, logger)
	if result != "" {
		t.Errorf("Expected empty string for empty IOCs, got '%s'", result)
	}
}

// mockNgsIEMClient implements ngsiem.ClientService for testing uploadEntriesToNGSIEM retry logic.
type mockNgsIEMClient struct {
	ngsiem.ClientService
	updateLookupFileEntriesFunc func(params *ngsiem.UpdateLookupFileEntriesParams, opts ...ngsiem.ClientOption) (*ngsiem.UpdateLookupFileEntriesOK, error)
	callCount                   int
}

func (m *mockNgsIEMClient) UpdateLookupFileEntries(params *ngsiem.UpdateLookupFileEntriesParams, opts ...ngsiem.ClientOption) (*ngsiem.UpdateLookupFileEntriesOK, error) {
	m.callCount++
	return m.updateLookupFileEntriesFunc(params, opts...)
}

func TestUploadEntriesToNGSIEM_RetryOn429(t *testing.T) {
	// Create a temp CSV file
	tmpFile, err := os.CreateTemp("", "test_upload_*.csv")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(tmpFile.Name())
	tmpFile.WriteString("destination.ip,confidence,threat_type,severity,source,tags,expiration_ts\n1.2.3.4,90,malware,high,test,tag1,2099-01-01\n")
	tmpFile.Close()

	mock := &mockNgsIEMClient{
		updateLookupFileEntriesFunc: func(params *ngsiem.UpdateLookupFileEntriesParams, opts ...ngsiem.ClientOption) (*ngsiem.UpdateLookupFileEntriesOK, error) {
			return nil, &runtime.APIError{Code: 429, OperationName: "UpdateLookupFileEntries"}
		},
	}

	falconClient := &client.CrowdStrikeAPISpecification{
		Ngsiem: mock,
	}

	ctx := context.Background()
	logger := slog.Default()

	_, err = uploadEntriesToNGSIEM(ctx, falconClient, tmpFile.Name(), "anomali_threatstream_ip.csv", "test-repo", logger)
	if err == nil {
		t.Fatal("Expected error after retries exhausted, got nil")
	}
	if !strings.Contains(err.Error(), "failed after") {
		t.Errorf("Expected 'failed after' in error, got: %s", err.Error())
	}
	// maxRetries is 5, so we expect 5 calls
	if mock.callCount != 5 {
		t.Errorf("Expected 5 retry attempts, got %d", mock.callCount)
	}
}

func TestUploadEntriesToNGSIEM_RetryOn503(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "test_upload_*.csv")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(tmpFile.Name())
	tmpFile.WriteString("destination.ip,confidence,threat_type,severity,source,tags,expiration_ts\n1.2.3.4,90,malware,high,test,tag1,2099-01-01\n")
	tmpFile.Close()

	mock := &mockNgsIEMClient{
		updateLookupFileEntriesFunc: func(params *ngsiem.UpdateLookupFileEntriesParams, opts ...ngsiem.ClientOption) (*ngsiem.UpdateLookupFileEntriesOK, error) {
			return nil, &runtime.APIError{Code: 503, OperationName: "UpdateLookupFileEntries"}
		},
	}

	falconClient := &client.CrowdStrikeAPISpecification{
		Ngsiem: mock,
	}

	ctx := context.Background()
	logger := slog.Default()

	_, err = uploadEntriesToNGSIEM(ctx, falconClient, tmpFile.Name(), "anomali_threatstream_ip.csv", "test-repo", logger)
	if err == nil {
		t.Fatal("Expected error after retries exhausted, got nil")
	}
	if mock.callCount != 5 {
		t.Errorf("Expected 5 retry attempts, got %d", mock.callCount)
	}
}

func TestUploadEntriesToNGSIEM_NoRetryOnNonRetryableError(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "test_upload_*.csv")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(tmpFile.Name())
	tmpFile.WriteString("destination.ip,confidence,threat_type,severity,source,tags,expiration_ts\n1.2.3.4,90,malware,high,test,tag1,2099-01-01\n")
	tmpFile.Close()

	mock := &mockNgsIEMClient{
		updateLookupFileEntriesFunc: func(params *ngsiem.UpdateLookupFileEntriesParams, opts ...ngsiem.ClientOption) (*ngsiem.UpdateLookupFileEntriesOK, error) {
			return nil, &runtime.APIError{Code: 400, OperationName: "UpdateLookupFileEntries"}
		},
	}

	falconClient := &client.CrowdStrikeAPISpecification{
		Ngsiem: mock,
	}

	ctx := context.Background()
	logger := slog.Default()

	_, err = uploadEntriesToNGSIEM(ctx, falconClient, tmpFile.Name(), "anomali_threatstream_ip.csv", "test-repo", logger)
	if err == nil {
		t.Fatal("Expected error on non-retryable status, got nil")
	}
	// Should fail immediately without retrying
	if mock.callCount != 1 {
		t.Errorf("Expected 1 attempt (no retry), got %d", mock.callCount)
	}
}

func TestUploadEntriesToNGSIEM_SucceedsAfterRetry(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "test_upload_*.csv")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(tmpFile.Name())
	tmpFile.WriteString("destination.ip,confidence,threat_type,severity,source,tags,expiration_ts\n1.2.3.4,90,malware,high,test,tag1,2099-01-01\n")
	tmpFile.Close()

	callCount := 0
	mock := &mockNgsIEMClient{
		updateLookupFileEntriesFunc: func(params *ngsiem.UpdateLookupFileEntriesParams, opts ...ngsiem.ClientOption) (*ngsiem.UpdateLookupFileEntriesOK, error) {
			callCount++
			// Fail with 429 on first two calls, succeed on the third
			if callCount <= 2 {
				return nil, &runtime.APIError{Code: 429, OperationName: "UpdateLookupFileEntries"}
			}
			return &ngsiem.UpdateLookupFileEntriesOK{XCSTRACEID: "trace-123"}, nil
		},
	}

	falconClient := &client.CrowdStrikeAPISpecification{
		Ngsiem: mock,
	}

	ctx := context.Background()
	logger := slog.Default()

	result, err := uploadEntriesToNGSIEM(ctx, falconClient, tmpFile.Name(), "anomali_threatstream_ip.csv", "test-repo", logger)
	if err != nil {
		t.Fatalf("Expected success after retry, got error: %v", err)
	}
	if result["status"] != "success" {
		t.Errorf("Expected status 'success', got %v", result["status"])
	}
	if result["trace_id"] != "trace-123" {
		t.Errorf("Expected trace_id 'trace-123', got %v", result["trace_id"])
	}
	if callCount != 3 {
		t.Errorf("Expected 3 attempts, got %d", callCount)
	}
}

// ===== Tests for multi-page fetch parameter clamping =====

func TestMaxBatchSizeMBClamping(t *testing.T) {
	tests := []struct {
		name     string
		input    int
		expected int
	}{
		{"zero defaults to 20", 0, 20},
		{"negative defaults to 20", -5, 20},
		{"within range unchanged", 25, 25},
		{"at lower bound", 1, 1},
		{"at upper bound", 50, 50},
		{"above upper bound clamped to 50", 200, 50},
		{"way above upper bound clamped to 50", 999, 50},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := clampBatchSizeMB(tt.input)
			if result != tt.expected {
				t.Errorf("clampBatchSizeMB(%d) = %d, expected %d", tt.input, result, tt.expected)
			}
		})
	}
}

func TestMaxFetchTimeSecondsClamping(t *testing.T) {
	tests := []struct {
		name     string
		input    int
		expected int
	}{
		{"zero defaults to 300", 0, 300},
		{"negative defaults to 300", -10, 300},
		{"within range unchanged", 120, 120},
		{"at lower bound", 30, 30},
		{"at upper bound", 600, 600},
		{"above upper bound clamped to 600", 900, 600},
		{"below lower bound clamped to 30", 15, 30},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := clampFetchTimeSeconds(tt.input)
			if result != tt.expected {
				t.Errorf("clampFetchTimeSeconds(%d) = %d, expected %d", tt.input, result, tt.expected)
			}
		})
	}
}

func TestMultiPageStopConditionNoNextToken(t *testing.T) {
	// Simulates the stop condition where meta has no next token
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	meta := map[string]interface{}{} // No "next" key
	iocs := []IOC{{IP: "1.2.3.4", UpdateID: "100"}}

	nextToken := extractNextToken(meta, iocs, logger)
	if nextToken != "" {
		t.Errorf("Expected empty next token for meta without next, got %q", nextToken)
	}
}

func TestMultiPageStopConditionEmptyIOCs(t *testing.T) {
	// When zero IOCs are returned, extractNextToken should return empty
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	meta := map[string]interface{}{
		"next": "https://api.example.com/v2/indicators?search_after=500&limit=1000",
	}
	var emptyIOCs []IOC

	nextToken := extractNextToken(meta, emptyIOCs, logger)
	if nextToken != "" {
		t.Errorf("Expected empty next token for empty IOCs, got %q", nextToken)
	}
}

func TestMultiPageSizeEstimation(t *testing.T) {
	// Test that estimateCSVBytes produces accurate size estimates
	// based on actual IOC field lengths instead of a fixed constant.

	// Build a realistic IOC for measurement
	sampleIOC := IOC{
		IP:           "10.0.1.100",
		Confidence:   85,
		ThreatType:   "c2",
		Meta:         IOCMeta{Severity: "high"},
		Source:       "Anomali",
		Tags:         []map[string]string{{"name": "apt"}, {"name": "malware"}},
		ExpirationTs: "2026-12-31T00:00:00",
	}
	oneIOCBytes := estimateCSVBytes([]IOC{sampleIOC})

	tests := []struct {
		name          string
		iocCount      int
		maxBatchBytes int64
		shouldExceed  bool
	}{
		{"under limit", 100, 1024 * 1024, false},
		{"over limit", 15000, 1024 * 1024, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			iocs := make([]IOC, tt.iocCount)
			for i := range iocs {
				iocs[i] = sampleIOC
			}
			estimatedBytes := estimateCSVBytes(iocs)
			// Sanity: should scale linearly
			expectedBytes := oneIOCBytes * int64(tt.iocCount)
			if estimatedBytes != expectedBytes {
				t.Errorf("estimateCSVBytes not linear: got %d, want %d", estimatedBytes, expectedBytes)
			}
			exceeded := estimatedBytes >= tt.maxBatchBytes
			if exceeded != tt.shouldExceed {
				t.Errorf("Size estimation for %d IOCs: estimated=%d, maxBatch=%d, exceeded=%v, expected=%v",
					tt.iocCount, estimatedBytes, tt.maxBatchBytes, exceeded, tt.shouldExceed)
			}
		})
	}
}

func TestMultiPageNextTokenExtraction(t *testing.T) {
	// Test that extractNextToken correctly extracts tokens across multiple pages
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	iocs := []IOC{{IP: "1.2.3.4", UpdateID: "100"}}

	// Page 1 meta with search_after
	meta1 := map[string]interface{}{
		"next": "https://api.example.com/v2/indicators?search_after=500&limit=1000",
	}
	token1 := extractNextToken(meta1, iocs, logger)
	if token1 != "500" {
		t.Errorf("Page 1: expected token '500', got %q", token1)
	}

	// Page 2 meta with different search_after
	meta2 := map[string]interface{}{
		"next": "https://api.example.com/v2/indicators?search_after=1000&limit=1000",
	}
	token2 := extractNextToken(meta2, iocs, logger)
	if token2 != "1000" {
		t.Errorf("Page 2: expected token '1000', got %q", token2)
	}

	// Final page with no next (end of data)
	meta3 := map[string]interface{}{}
	token3 := extractNextToken(meta3, iocs, logger)
	if token3 != "" {
		t.Errorf("Final page: expected empty token, got %q", token3)
	}
}

// ===== Tests for fetchIOCsMultiPage =====

// mockFetchPage builds a fetchPageFunc that returns scripted responses per call index.
// Each entry in pages is a (iocs, meta, err) triple. The mock also records
// the Next token it was called with so tests can assert token forwarding.
type mockPageResult struct {
	iocs []IOC
	meta map[string]interface{}
	err  error
}

func newMockFetchPage(pages []mockPageResult) (fetchPageFunc, *[]string) {
	callIdx := 0
	var recordedTokens []string
	fn := func(_ context.Context, _ *client.CrowdStrikeAPISpecification,
		r fdk.RequestOf[IngestRequest], _ *IngestJob, _ *slog.Logger,
	) ([]IOC, map[string]interface{}, error) {
		recordedTokens = append(recordedTokens, r.Body.Next)
		if callIdx >= len(pages) {
			return nil, nil, fmt.Errorf("unexpected call %d", callIdx)
		}
		p := pages[callIdx]
		callIdx++
		return p.iocs, p.meta, p.err
	}
	return fn, &recordedTokens
}

func TestFetchIOCsMultiPageSinglePage(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctx := context.Background()

	iocs := []IOC{{IP: "1.2.3.4", IType: "ip", UpdateID: "100"}}
	mock, tokens := newMockFetchPage([]mockPageResult{
		{iocs: iocs, meta: map[string]interface{}{} /* no next */},
	})

	result, meta, err := fetchIOCsMultiPage(ctx, nil, fdk.RequestOf[IngestRequest]{}, nil,
		10*1024*1024, 60*time.Second, mock, logger)

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(result) != 1 {
		t.Errorf("expected 1 IOC, got %d", len(result))
	}
	if meta == nil {
		t.Error("expected non-nil meta")
	}
	if len(*tokens) != 1 {
		t.Errorf("expected 1 call, got %d", len(*tokens))
	}
}

func TestFetchIOCsMultiPageAccumulation(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctx := context.Background()

	page1IOCs := []IOC{{IP: "1.1.1.1", IType: "ip", UpdateID: "100"}}
	page2IOCs := []IOC{{IP: "2.2.2.2", IType: "ip", UpdateID: "200"}}
	page3IOCs := []IOC{{IP: "3.3.3.3", IType: "ip", UpdateID: "300"}}
	mock, _ := newMockFetchPage([]mockPageResult{
		{iocs: page1IOCs, meta: map[string]interface{}{"next": "https://api.example.com?search_after=100"}},
		{iocs: page2IOCs, meta: map[string]interface{}{"next": "https://api.example.com?search_after=200"}},
		{iocs: page3IOCs, meta: map[string]interface{}{}},
	})

	result, _, err := fetchIOCsMultiPage(ctx, nil, fdk.RequestOf[IngestRequest]{}, nil,
		100*1024*1024, 60*time.Second, mock, logger)

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(result) != 3 {
		t.Errorf("expected 3 IOCs accumulated, got %d", len(result))
	}
}

func TestFetchIOCsMultiPageTokenForwarding(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctx := context.Background()

	page1IOCs := []IOC{{IP: "1.1.1.1", IType: "ip", UpdateID: "100"}}
	page2IOCs := []IOC{{IP: "2.2.2.2", IType: "ip", UpdateID: "200"}}
	mock, tokens := newMockFetchPage([]mockPageResult{
		{iocs: page1IOCs, meta: map[string]interface{}{"next": "https://api.example.com?search_after=100"}},
		{iocs: page2IOCs, meta: map[string]interface{}{}},
	})

	r := fdk.RequestOf[IngestRequest]{}
	r.Body.Next = "initial-token"

	_, _, err := fetchIOCsMultiPage(ctx, nil, r, nil,
		100*1024*1024, 60*time.Second, mock, logger)

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(*tokens) != 2 {
		t.Fatalf("expected 2 calls, got %d", len(*tokens))
	}
	if (*tokens)[0] != "initial-token" {
		t.Errorf("first call should use initial token, got %q", (*tokens)[0])
	}
	if (*tokens)[1] != "100" {
		t.Errorf("second call should use token '100', got %q", (*tokens)[1])
	}
}

func TestFetchIOCsMultiPageStopsOnSizeLimit(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctx := context.Background()

	// Create IOCs large enough to exceed a tiny batch limit
	bigIOC := IOC{IP: "1.1.1.1", IType: "ip", Value: strings.Repeat("x", 500), UpdateID: "100"}
	page1IOCs := make([]IOC, 100)
	for i := range page1IOCs {
		page1IOCs[i] = bigIOC
	}
	mock, tokens := newMockFetchPage([]mockPageResult{
		{iocs: page1IOCs, meta: map[string]interface{}{"next": "https://api.example.com?search_after=100"}},
		// Should never reach page 2
		{iocs: []IOC{{IP: "9.9.9.9"}}, meta: map[string]interface{}{}},
	})

	// Use a tiny batch limit that page1 will exceed
	tinyBatchBytes := int64(1) // 1 byte
	result, _, err := fetchIOCsMultiPage(ctx, nil, fdk.RequestOf[IngestRequest]{}, nil,
		tinyBatchBytes, 60*time.Second, mock, logger)

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(result) != 100 {
		t.Errorf("expected 100 IOCs from first page only, got %d", len(result))
	}
	if len(*tokens) != 1 {
		t.Errorf("expected only 1 fetch call (stopped on size), got %d", len(*tokens))
	}
}

func TestFetchIOCsMultiPageStopsOnTimeLimit(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctx := context.Background()

	page1IOCs := []IOC{{IP: "1.1.1.1", IType: "ip", UpdateID: "100"}}
	mock, tokens := newMockFetchPage([]mockPageResult{
		{iocs: page1IOCs, meta: map[string]interface{}{"next": "https://api.example.com?search_after=100"}},
		// Should never reach page 2
		{iocs: []IOC{{IP: "9.9.9.9"}}, meta: map[string]interface{}{}},
	})

	// Use a zero-duration time limit so it stops after the first page
	result, _, err := fetchIOCsMultiPage(ctx, nil, fdk.RequestOf[IngestRequest]{}, nil,
		100*1024*1024, 0*time.Second, mock, logger)

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(result) != 1 {
		t.Errorf("expected 1 IOC from first page only, got %d", len(result))
	}
	if len(*tokens) != 1 {
		t.Errorf("expected only 1 fetch call (stopped on time), got %d", len(*tokens))
	}
}

func TestFetchIOCsMultiPageStopsOnZeroIOCs(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctx := context.Background()

	page1IOCs := []IOC{{IP: "1.1.1.1", IType: "ip", UpdateID: "100"}}
	mock, tokens := newMockFetchPage([]mockPageResult{
		{iocs: page1IOCs, meta: map[string]interface{}{"next": "https://api.example.com?search_after=100"}},
		{iocs: []IOC{}, meta: map[string]interface{}{"next": "https://api.example.com?search_after=200"}},
		// Should never reach page 3
		{iocs: []IOC{{IP: "9.9.9.9"}}, meta: map[string]interface{}{}},
	})

	result, _, err := fetchIOCsMultiPage(ctx, nil, fdk.RequestOf[IngestRequest]{}, nil,
		100*1024*1024, 60*time.Second, mock, logger)

	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(result) != 1 {
		t.Errorf("expected 1 IOC (stopped after zero-IOC page), got %d", len(result))
	}
	if len(*tokens) != 2 {
		t.Errorf("expected 2 fetch calls, got %d", len(*tokens))
	}
}

func TestFetchIOCsMultiPageErrorFirstPageFails(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctx := context.Background()

	mock, _ := newMockFetchPage([]mockPageResult{
		{err: fmt.Errorf("connection refused")},
	})

	result, meta, err := fetchIOCsMultiPage(ctx, nil, fdk.RequestOf[IngestRequest]{}, nil,
		100*1024*1024, 60*time.Second, mock, logger)

	if err == nil {
		t.Fatal("expected error when first page fails")
	}
	if !strings.Contains(err.Error(), "connection refused") {
		t.Errorf("expected 'connection refused' in error, got %q", err.Error())
	}
	if result != nil {
		t.Errorf("expected nil result, got %d IOCs", len(result))
	}
	if meta != nil {
		t.Error("expected nil meta")
	}
}

func TestFetchIOCsMultiPageErrorLaterPageReturnsAccumulated(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctx := context.Background()

	page1IOCs := []IOC{
		{IP: "1.1.1.1", IType: "ip", UpdateID: "100"},
		{IP: "2.2.2.2", IType: "ip", UpdateID: "200"},
	}
	mock, _ := newMockFetchPage([]mockPageResult{
		{iocs: page1IOCs, meta: map[string]interface{}{"next": "https://api.example.com?search_after=200"}},
		{err: fmt.Errorf("timeout")},
	})

	result, meta, err := fetchIOCsMultiPage(ctx, nil, fdk.RequestOf[IngestRequest]{}, nil,
		100*1024*1024, 60*time.Second, mock, logger)

	// Should return error alongside accumulated IOCs from page 1 (partial result)
	if err == nil {
		t.Fatal("expected error for partial fetch")
	}
	if !strings.Contains(err.Error(), "timeout") {
		t.Errorf("expected 'timeout' in error, got %q", err.Error())
	}
	if len(result) != 2 {
		t.Errorf("expected 2 accumulated IOCs, got %d", len(result))
	}
	if meta == nil {
		t.Error("expected non-nil meta from successful page 1")
	}
}

// mockAPIIntegrationsClient implements api_integrations.ClientService for testing fetchIOCsFromAnomali.
type mockAPIIntegrationsClient struct {
	api_integrations.ClientService
	executeCommandProxyFunc func(params *api_integrations.ExecuteCommandProxyParams, opts ...api_integrations.ClientOption) (*api_integrations.ExecuteCommandProxyOK, error)
	callCount               int
}

func (m *mockAPIIntegrationsClient) ExecuteCommandProxy(params *api_integrations.ExecuteCommandProxyParams, opts ...api_integrations.ClientOption) (*api_integrations.ExecuteCommandProxyOK, error) {
	m.callCount++
	return m.executeCommandProxyFunc(params, opts...)
}

// fastAnomaliRetries shrinks the Anomali retry backoff for the duration of a test.
func fastAnomaliRetries(t *testing.T) {
	t.Helper()
	orig := anomaliRetryBackoff
	anomaliRetryBackoff = time.Millisecond
	t.Cleanup(func() { anomaliRetryBackoff = orig })
}

func anomaliOKResponse() *api_integrations.ExecuteCommandProxyOK {
	return &api_integrations.ExecuteCommandProxyOK{
		Payload: map[string]interface{}{
			"objects": []interface{}{
				map[string]interface{}{"id": float64(1), "itype": "ip", "ip": "1.2.3.4"},
			},
			"meta": map[string]interface{}{"total_count": float64(1)},
		},
	}
}

func runFetchIOCs(t *testing.T, ctx context.Context, mock *mockAPIIntegrationsClient) ([]IOC, error) {
	t.Helper()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	falconClient := &client.CrowdStrikeAPISpecification{APIIntegrations: mock}
	req := fdk.RequestOf[IngestRequest]{Body: IngestRequest{Type: "ip"}}
	iocs, _, err := fetchIOCsFromAnomali(ctx, falconClient, req, nil, logger)
	return iocs, err
}

func TestFetchIOCsFromAnomali_TransientErrorRetriesThenSucceeds(t *testing.T) {
	fastAnomaliRetries(t)
	tests := []struct {
		name string
		err  error
	}{
		{"typed 500 from gofalcon", api_integrations.NewExecuteCommandProxyInternalServerError()},
		{"typed 429 from gofalcon", api_integrations.NewExecuteCommandProxyTooManyRequests()},
		{"502 APIError", &runtime.APIError{Code: 502, OperationName: "ExecuteCommandProxy"}},
		{"503 APIError", &runtime.APIError{Code: 503, OperationName: "ExecuteCommandProxy"}},
		{"504 APIError", &runtime.APIError{Code: 504, OperationName: "ExecuteCommandProxy"}},
		{"network error without a status", fmt.Errorf("dial tcp: connection reset by peer")},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mock := &mockAPIIntegrationsClient{}
			mock.executeCommandProxyFunc = func(params *api_integrations.ExecuteCommandProxyParams, opts ...api_integrations.ClientOption) (*api_integrations.ExecuteCommandProxyOK, error) {
				if mock.callCount == 1 {
					return nil, tc.err
				}
				return anomaliOKResponse(), nil
			}

			iocs, err := runFetchIOCs(t, context.Background(), mock)
			if err != nil {
				t.Fatalf("expected success after retry, got error: %v", err)
			}
			if len(iocs) != 1 || iocs[0].IP != "1.2.3.4" {
				t.Errorf("expected the IOC from the retried call, got %+v", iocs)
			}
			if mock.callCount != 2 {
				t.Errorf("expected 2 calls (1 failure + 1 success), got %d", mock.callCount)
			}
		})
	}
}

func TestFetchIOCsFromAnomali_ServerErrorStopsAfterTwoRetries(t *testing.T) {
	fastAnomaliRetries(t)
	mock := &mockAPIIntegrationsClient{}
	mock.executeCommandProxyFunc = func(params *api_integrations.ExecuteCommandProxyParams, opts ...api_integrations.ClientOption) (*api_integrations.ExecuteCommandProxyOK, error) {
		return nil, api_integrations.NewExecuteCommandProxyInternalServerError()
	}

	_, err := runFetchIOCs(t, context.Background(), mock)
	if err == nil {
		t.Fatal("expected an error after exhausting server-error retries, got nil")
	}
	if !strings.Contains(err.Error(), "API call failed after 2 retries") {
		t.Errorf("expected the retries-exhausted error, got %v", err)
	}
	if mock.callCount != anomaliMaxServerErrorRetries+1 {
		t.Errorf("expected %d calls, got %d", anomaliMaxServerErrorRetries+1, mock.callCount)
	}
}

func TestFetchIOCsFromAnomali_RateLimitGetsFullRetryBudget(t *testing.T) {
	fastAnomaliRetries(t)
	mock := &mockAPIIntegrationsClient{}
	mock.executeCommandProxyFunc = func(params *api_integrations.ExecuteCommandProxyParams, opts ...api_integrations.ClientOption) (*api_integrations.ExecuteCommandProxyOK, error) {
		return nil, api_integrations.NewExecuteCommandProxyTooManyRequests()
	}

	_, err := runFetchIOCs(t, context.Background(), mock)
	if err == nil || !strings.Contains(err.Error(), "rate limit exceeded after 5 retries") {
		t.Fatalf("expected the rate-limit-exhausted error, got %v", err)
	}
	if mock.callCount != 6 {
		t.Errorf("expected 6 calls (1 + 5 retries), got %d", mock.callCount)
	}
}

func TestFetchIOCsFromAnomali_ClientErrorFailsWithoutRetry(t *testing.T) {
	fastAnomaliRetries(t)
	tests := []struct {
		name string
		err  error
		code int
	}{
		{"400", api_integrations.NewExecuteCommandProxyBadRequest(), 400},
		{"401", api_integrations.NewExecuteCommandProxyUnauthorized(), 401},
		{"403", api_integrations.NewExecuteCommandProxyForbidden(), 403},
		{"404", api_integrations.NewExecuteCommandProxyNotFound(), 404},
		{"501 APIError", &runtime.APIError{Code: 501, OperationName: "ExecuteCommandProxy"}, 501},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mock := &mockAPIIntegrationsClient{}
			mock.executeCommandProxyFunc = func(params *api_integrations.ExecuteCommandProxyParams, opts ...api_integrations.ClientOption) (*api_integrations.ExecuteCommandProxyOK, error) {
				return nil, tc.err
			}

			_, err := runFetchIOCs(t, context.Background(), mock)
			want := fmt.Sprintf("Anomali API call failed with status %d", tc.code)
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("expected %q, got %v", want, err)
			}
			if mock.callCount != 1 {
				t.Errorf("expected exactly 1 call for a non-retryable status, got %d", mock.callCount)
			}
		})
	}
}

func TestFetchIOCsFromAnomali_ContextCancelledDuringBackoff(t *testing.T) {
	// Keep the real 5s backoff so a 50ms context expires while the retry waits.
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	mock := &mockAPIIntegrationsClient{}
	mock.executeCommandProxyFunc = func(params *api_integrations.ExecuteCommandProxyParams, opts ...api_integrations.ClientOption) (*api_integrations.ExecuteCommandProxyOK, error) {
		return nil, api_integrations.NewExecuteCommandProxyInternalServerError()
	}

	start := time.Now()
	_, err := runFetchIOCs(t, ctx, mock)
	if err == nil || !strings.Contains(err.Error(), "context cancelled during retry backoff") {
		t.Fatalf("expected cancellation during backoff, got %v", err)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("expected the error to wrap context.DeadlineExceeded, got %v", err)
	}
	if mock.callCount != 1 {
		t.Errorf("expected exactly 1 attempt before the context expired, got %d", mock.callCount)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("expected the backoff to stop when the context expired, waited %v", elapsed)
	}
}

func TestAnomaliBackoff_DoublesAndCapsAt60s(t *testing.T) {
	tests := []struct {
		attempt int
		base    time.Duration
	}{
		{0, 5 * time.Second},
		{1, 10 * time.Second},
		{2, 20 * time.Second},
		{3, 40 * time.Second},
		{4, 60 * time.Second},
		{6, 60 * time.Second},
	}
	for _, tc := range tests {
		t.Run(fmt.Sprintf("attempt %d", tc.attempt), func(t *testing.T) {
			// Jitter adds up to 40% of the 5s base backoff, so at most 2s.
			for i := 0; i < 20; i++ {
				got := anomaliBackoff(tc.attempt)
				if got < tc.base || got > tc.base+2*time.Second {
					t.Fatalf("anomaliBackoff(%d) = %v, want between %v and %v", tc.attempt, got, tc.base, tc.base+2*time.Second)
				}
			}
		})
	}
}

func TestErrStatusCode(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want int
	}{
		{"runtime.APIError", &runtime.APIError{Code: 503}, 503},
		{"typed gofalcon 429", api_integrations.NewExecuteCommandProxyTooManyRequests(), 429},
		{"typed gofalcon 401", api_integrations.NewExecuteCommandProxyUnauthorized(), 401},
		{"plain error", fmt.Errorf("boom"), 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := errStatusCode(tc.err); got != tc.want {
				t.Errorf("errStatusCode() = %d, want %d", got, tc.want)
			}
		})
	}
}
