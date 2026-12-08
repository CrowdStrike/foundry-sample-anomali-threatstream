# Anomali ThreatStream Next-Gen SIEM Connector

Provides automated threat intelligence ingestion from Anomali ThreatStream APIs into Falcon Next-Gen SIEM lookup files.

## Prerequisites

- **Subscriptions**: Falcon Next-Gen SIEM, which stores the lookup files this app creates. Falcon Next-Gen SIEM, Falcon Foundry, Falcon Insight, or Charlotte Agentic SOAR lets you [install Falcon Foundry apps](https://docs.crowdstrike.com/access?ft:originId=y3b1305d). The base [execution entitlement tier](https://docs.crowdstrike.com/access?ft:originId=oe5fed33) includes 10,000 action executions a month, and the hourly workflow uses some of them on every run.
- **Scopes**: The app requests `ngsiem-lookup-files:read` and `ngsiem-lookup-files:write` to check for and update its lookup files, and `humio-auth-proxy:read` and `humio-auth-proxy:write` to upload them to your Falcon Next-Gen SIEM repository.
- **Roles**: App User, App Developer, or Falcon Administrator can install the app. The app defines no roles of its own, so anyone in your CID can use it once it's installed.
- **Credentials**: An Anomali ThreatStream account, its API URL (for example, `https://api.threatstream.com`), and an API key in `email:key` format. You enter these when you install the app.
- **Network**: Your ThreatStream API URL must be reachable from the Falcon cloud.

## Setup

### 1. Install App and Configure API
1. **Foundry > App catalog** → Search "Anomali ThreatStream Next-Gen SIEM Connector"
2. Click **Install** and enter your Anomali ThreatStream API credentials when prompted:
   - **API URL**: Your ThreatStream API endpoint (e.g., `https://api.threatstream.com`)
   - **API Key**: Your credentials in format `email:key`
3. Wait for installation to complete

### 2. Test Integration
1. **Fusion SOAR > Workflows** → Find `Anomali Threat Intelligence Ingest` workflow
2. Click **Execute** to trigger manual IOC ingestion
3. Monitor workflow execution logs and wait for completion
4. Verify data appears in **Next-Gen SIEM > Lookup files**:
   - Search for "anomali" to find uploaded lookup files
   - Look for files: `anomali_threatstream_ip.csv`, `anomali_threatstream_domain.csv`, `anomali_threatstream_url.csv`, `anomali_threatstream_email.csv`, `anomali_threatstream_hash_md5.csv` (and potentially SHA1/SHA256 variants)

## Usage

**Automated**: Hourly workflow `Anomali Threat Intelligence Ingest` runs in **Fusion SOAR > Workflows**

**Manual**: Execute function directly with optional parameters:
- `repository`: Target repository (default: "search-all")
- `status`: IOC status filter (default: "active")
- `feed_id`: Comma-separated Anomali feed IDs to filter ingestion (e.g., "0368,1390")
- `type`: IOC type filter for selective ingestion (options: "ip", "domain", "url", "email", "hash", "md5", "sha1", "sha256")
- `limit`: Number of records per API call (default: 1000, max: 1000)
- `max_batch_size_mb`: Max estimated CSV data (MB) to accumulate per invocation before processing (default: 20, range: 1-50)
- `max_fetch_time_seconds`: Max seconds to spend fetching pages from Anomali before processing (default: 300, range: 30-600)

> **Tip for large feeds**: With defaults, each hourly run processes up to 20 MB. For initial backfill of large feeds, raise `max_batch_size_mb` to 50 and `max_fetch_time_seconds` to 600 to process up to 50 MB per type per run. The function automatically resumes where it left off on the next scheduled run.

- `confidence_gt`: Filter IOCs with confidence score greater than specified value (0-100)
- `confidence_gte`: Filter IOCs with confidence score greater than or equal to specified value (0-100)
- `confidence_lt`: Filter IOCs with confidence score less than specified value (0-100)
- `confidence_lte`: Filter IOCs with confidence score less than or equal to specified value (0-100)
- `severity`: Filter IOCs by severity level assigned by Anomali machine-learning algorithms

### Filtering by Feed ID

To ingest IOCs from specific Anomali ThreatStream feeds, you can configure the `feed_id` parameter in the workflow using either the Falcon console or by editing the YAML directly.

#### Option 1: Edit Workflow via Foundry UI (Recommended)

1. **Navigate to App Manager**: Go to **Foundry > App manager**
2. **Open App Builder**: Find your app, click the three-dot menu, and select **Edit app**
3. **Access Logic Section**: In the left sidebar, click the **Logic** icon (lightbulb)
4. **Edit Workflow**: Click on **Anomali Threat Intelligence Ingest** workflow
5. **Configure Actions**:
   - Click on each **Anomali Ingest** action card (one per IOC type)
   - Update the `feed_id` field with your comma-separated feed IDs (e.g., `1234,2356`)
6. **Save Changes**: Click **Save and exit** in the top right

#### Option 2: Edit Workflow YAML Directly

Edit the workflow file `workflows/Anomali_Threat_Intelligence_Ingest.yml`:

```yaml
actions:
    IngestIP:
        properties:
            feed_id: "0368,1390"  # Add your Anomali feed IDs
            limit: 1000
            repository: search-all
            status: active
            type: ip
```

Repeat for each type-specific action (`IngestDomain`, `IngestURL`, `IngestEmail`, `IngestHash`).

After editing the YAML, redeploy the app using `foundry apps deploy`.

**Finding Feed IDs**: Log into the [Anomali ThreatStream platform](https://ui.threatstream.com) and navigate to **Manage > Feeds** in the left sidebar to view your available feeds and their IDs.

### Filtering by Confidence Score

To ingest only IOCs that meet specific confidence thresholds, you can configure confidence filtering parameters in the workflow. Confidence scores in Anomali ThreatStream range from 0 to 100, where higher values indicate greater certainty that the indicator is malicious.

Available confidence parameters:
- `confidence_gt`: Filter IOCs with confidence score **greater than** specified value
- `confidence_gte`: Filter IOCs with confidence score **greater than or equal to** specified value
- `confidence_lt`: Filter IOCs with confidence score **less than** specified value
- `confidence_lte`: Filter IOCs with confidence score **less than or equal to** specified value

#### Option 1: Edit Workflow via Foundry UI (Recommended)

1. **Navigate to App Manager**: Go to **Foundry > App manager**
2. **Open App Builder**: Find your app, click the three-dot menu, and select **Edit app**
3. **Access Logic Section**: In the left sidebar, click the **Logic** icon (lightbulb)
4. **Edit Workflow**: Click on **Anomali Threat Intelligence Ingest** workflow
5. **Configure Actions**:
   - Click on each **Anomali Ingest** action card (one per IOC type)
   - Add a confidence filter field (e.g., `confidence_gte: 70` for high-confidence IOCs only)
6. **Save Changes**: Click **Save and exit** in the top right

#### Option 2: Edit Workflow YAML Directly

Edit the workflow file `workflows/Anomali_Threat_Intelligence_Ingest.yml`:

```yaml
actions:
    IngestIP:
        properties:
            confidence_gte: 70  # Only ingest IOCs with confidence >= 70
            limit: 1000
            repository: search-all
            status: active
            type: ip
```

Repeat for each type-specific action.

You can combine multiple confidence filters for range-based filtering:

```yaml
actions:
    IngestIP:
        properties:
            confidence_gte: 50   # Minimum confidence of 50
            confidence_lt: 90    # Maximum confidence below 90
            limit: 1000
            repository: search-all
            status: active
            type: ip
```

After editing the YAML, redeploy the app using `foundry apps deploy`.

**Understanding Confidence Scores**: Anomali ThreatStream assigns confidence scores based on multiple factors including source reliability, corroboration from multiple feeds, and historical accuracy. A score of 70+ generally indicates high-confidence threat intelligence suitable for automated blocking, while scores below 50 may require additional investigation before taking action.

### Filtering by Severity

To ingest only IOCs that match a specific severity level, you can configure the `severity` parameter in the workflow. Severity in Anomali ThreatStream is assigned to indicators through machine-learning algorithms.

#### Option 1: Edit Workflow via Foundry UI (Recommended)

1. **Navigate to App Manager**: Go to **Foundry > App manager**
2. **Open App Builder**: Find your app, click the three-dot menu, and select **Edit app**
3. **Access Logic Section**: In the left sidebar, click the **Logic** icon (lightbulb)
4. **Edit Workflow**: Click on **Anomali Threat Intelligence Ingest** workflow
5. **Configure Actions**:
   - Click on each **Anomali Ingest** action card (one per IOC type)
   - Add a `severity` field with the desired severity level (e.g., `severity: high`)
6. **Save Changes**: Click **Save and exit** in the top right

#### Option 2: Edit Workflow YAML Directly

Edit the workflow file `workflows/Anomali_Threat_Intelligence_Ingest.yml`:

```yaml
actions:
    IngestIP:
        properties:
            severity: high  # Filter by severity level
            limit: 1000
            repository: search-all
            status: active
            type: ip
```

Repeat for each type-specific action.

After editing the YAML, redeploy the app using `foundry apps deploy`.

You can combine severity with other filters like confidence for more precise filtering:

```yaml
actions:
    IngestIP:
        properties:
            severity: high
            confidence_gte: 70
            limit: 1000
            repository: search-all
            status: active
            type: ip
```

## Data Output

**IOC Types**: IP addresses, domains, URLs, email addresses, MD5/SHA1/SHA256 hashes

**ECS-Compliant Fields**: 
- IPs: `destination.ip`, confidence, threat_type, severity, source, tags, expiration_ts
- Domains: `dns.domain.name`, confidence, threat_type, severity, source, tags, expiration_ts
- URLs: `url.original`, confidence, threat_type, severity, source, tags, expiration_ts
- Emails: `email.sender.address`, confidence, threat_type, severity, source, tags, expiration_ts
- Hashes: `file.hash.md5/sha1/sha256`, confidence, threat_type, severity, source, tags, expiration_ts

**Output Format**: CSV lookup files uploaded to Falcon Next-Gen SIEM repository for joining with host data

## Monitoring

**Function Logs**: View execution logs in **Advanced Event Search**:
```json
// Function execution logs (replace YOUR_FUNCTION_ID with actual function ID after deployment)
#event_simpleName=FunctionLogMessage | fn_id="YOUR_FUNCTION_ID"

// Workflow execution logs (replace YOUR_WORKFLOW_ID with actual workflow ID after deployment)
#event_simpleName=FusionWorkflowEvent | definition_id="YOUR_WORKFLOW_ID"
```

**Verify Lookup Files Work**: Test that lookup files are properly created and functional. The values in the first line of each query should match a value in the lookup file to see data.
```json
// Test IP lookup file 
| createEvents(["{\"fake\":\"event\", \"destination.ip\": \"23.98.23.98\"}"]) | parseJson()
| destination.ip=*
| match(file="anomali_threatstream_ip.csv", column=destination.ip, field=destination.ip, strict=true, include=[confidence, threat_type, severity, source])

// Test domain lookup file
| createEvents(["{\"fake\":\"event\", \"DomainName\": \"gen1xyz.com\"}"]) | parseJson()
| DomainName=*
| match(file="anomali_threatstream_domain.csv", field=[DomainName], column=dns.domain.name, strict=true, include=[confidence, threat_type, severity, source])

// Test email lookup file
| createEvents(["{\"fake\":\"event\", \"SenderAddress\": \"rfv4@edc.com\"}"]) | parseJson()
| SenderAddress=*
| match(file="anomali_threatstream_email.csv", field=[SenderAddress], column=email.sender.address, strict=true, include=[confidence, threat_type, severity, source])
```

**Job Status**: Function includes `/jobs` endpoint to check ingestion job status and collections track incremental sync progress.

## Threat Intelligence Queries

**Join IOC Lookup Files with Host Events** (similar to Splunk Anomali App):

```json
// Detect malicious IP connections using lookup files
#event_simpleName=NetworkConnectIP4
| match(file="anomali_threatstream_ip.csv", field=[RemoteAddressIP4], column=[destination.ip])
| table([ComputerName, UserName, RemoteAddressIP4, threat_type, severity, confidence, source])

// Detect malicious domain lookups using lookup files
#event_simpleName=DnsRequest
| match(file="anomali_threatstream_domain.csv", field=[DomainName], column=[dns.domain.name])
| table([ComputerName, UserName, DomainName, threat_type, severity, confidence, source])

// Detect malicious file hashes using lookup files
#event_simpleName=ProcessRollup2
| match(file="anomali_threatstream_hash_md5.csv", field=[MD5HashData], column=[file.hash.md5])
| table([ComputerName, UserName, FileName, MD5HashData, threat_type, severity, confidence, source])

// Detect malicious email addresses using lookup files
#event_simpleName=EmailMessage OR #event_simpleName=EmailDelivery
| match(file="anomali_threatstream_email.csv", field=[SenderAddress], column=[email.sender.address])
| table([ComputerName, UserName, SenderAddress, threat_type, severity, confidence, source])

// Combined threat hunting across multiple IOC types
#event_simpleName=NetworkConnectIP4 OR #event_simpleName=DnsRequest OR #event_simpleName=ProcessRollup2
| case {
    #event_simpleName=NetworkConnectIP4 | match(file="anomali_threatstream_ip.csv", field=[RemoteAddressIP4], column=[destination.ip]) | ioc_value := RemoteAddressIP4 | ioc_type := "ip" ;
    #event_simpleName=DnsRequest | match(file="anomali_threatstream_domain.csv", field=[DomainName], column=[dns.domain.name]) | ioc_value := DomainName | ioc_type := "domain" ;
    #event_simpleName=ProcessRollup2 | match(file="anomali_threatstream_hash_md5.csv", field=[MD5HashData], column=[file.hash.md5]) | ioc_value := MD5HashData | ioc_type := "hash" ;
  }
| table([ComputerName, UserName, ioc_value, ioc_type, threat_type, confidence, source, @timestamp])

// Match domains against first and third-party data in the same query
#repo!=xdr_indicatorsrepo
| DomainName=* OR destination.domain=*
| coalesce([DomainName, destination.domain], as=destination.domain)
| match(file="anomali_threatstream_domain.csv", field=[destination.domain], column=[dns.domain.name])
| table([#repo, #type, destination.domain, threat_type, confidence, source, @id])
```

**Create Detection Rules**: Use IOC lookups in custom detection rules for automated alerting when threats match your environment.

