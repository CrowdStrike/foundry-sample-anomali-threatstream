"""Test module for the Anomali ThreatStream IOC ingestion function."""
# pylint: disable=too-many-lines,too-many-public-methods,import-outside-toplevel
# pylint: disable=redefined-outer-name,reimported,unused-variable,unspecified-encoding

import csv
import unittest
import importlib
from unittest.mock import patch, MagicMock
import tempfile
import os
import json

from crowdstrike.foundry.function import Request

import main


def mock_handler(*_args, **_kwargs):
    """Mock handler decorator for testing."""
    def identity(func):
        return func
    return identity


class AnomaliFunctionTestCase(unittest.TestCase):
    """Test case class for Anomali function handler tests."""

    @classmethod
    def setUpClass(cls):
        """Set up test fixtures once for all test methods."""
        cls.handler_patcher = patch("crowdstrike.foundry.function.Function.handler", new=mock_handler)
        cls.handler_patcher.start()
        # Mock time.sleep globally to prevent slow tests from retry/backoff logic
        cls.sleep_patcher = patch("main.time.sleep")
        cls.sleep_patcher.start()
        importlib.reload(main)

    @classmethod
    def tearDownClass(cls):
        """Clean up after all tests."""
        cls.handler_patcher.stop()
        cls.sleep_patcher.stop()

    def test_get_last_update_id_not_found(self):
        """Test get_last_update_id when no previous update exists."""
        mock_custom_storage = MagicMock()
        mock_logger = MagicMock()
        headers = {"X-CS-APP-ID": "test-app"}

        # Mock GetObject to raise exception (object doesn't exist)
        mock_custom_storage.GetObject.side_effect = Exception("Object not found")

        result = main.get_last_update_id(mock_custom_storage, None, mock_logger)

        self.assertIsNone(result)
        mock_logger.info.assert_called_with("No previous update_id found for all types, will fetch recent data")

    def test_get_last_update_id_success(self):
        """Test get_last_update_id when previous update exists."""
        mock_custom_storage = MagicMock()
        mock_logger = MagicMock()
        headers = {"X-CS-APP-ID": "test-app"}

        update_data = {
            "update_id": "12345",
            "created_timestamp": "2024-01-01T10:00:00Z"
        }

        # Mock GetObject response - function uses direct GetObject approach
        mock_custom_storage.GetObject.return_value = json.dumps(update_data).encode('utf-8')

        result = main.get_last_update_id(mock_custom_storage, None, mock_logger)

        self.assertEqual(result, update_data)

    def test_get_last_update_id_not_found_due_to_error(self):
        """Test get_last_update_id when object doesn't exist (normal case)."""
        mock_custom_storage = MagicMock()
        mock_logger = MagicMock()

        # Mock the GetObject method to raise an exception (object not found)
        mock_custom_storage.GetObject.side_effect = Exception("Object not found")

        result = main.get_last_update_id(mock_custom_storage, None, mock_logger)

        # Should return None when object doesn't exist
        self.assertIsNone(result)

    def test_save_update_id_success(self):
        """Test save_update_id success."""
        mock_custom_storage = MagicMock()
        mock_logger = MagicMock()
        headers = {"X-CS-APP-ID": "test-app"}

        update_data = {"update_id": "12345"}
        mock_custom_storage.PutObject.return_value = {"status_code": 200}

        main.save_update_id(mock_custom_storage, update_data, None, mock_logger)

        mock_custom_storage.PutObject.assert_called_once_with(body=update_data,
                                                       collection_name="update_id_tracker",
                                                       object_key="last_update")

    @patch('main.time.sleep')
    def test_save_update_id_error(self, mock_sleep):  # pylint: disable=unused-argument
        """Test save_update_id error handling."""
        mock_custom_storage = MagicMock()
        mock_logger = MagicMock()

        update_data = {"update_id": "12345"}
        mock_custom_storage.PutObject.return_value = {"status_code": 500}

        with self.assertRaises(Exception):
            main.save_update_id(mock_custom_storage, update_data, None, mock_logger)

    def test_create_job_first_run(self):
        """Test create_job for first run (no previous update)."""
        mock_custom_storage = MagicMock()
        mock_logger = MagicMock()
        headers = {"X-CS-APP-ID": "test-app"}

        mock_custom_storage.PutObject.return_value = {"status_code": 200}

        with patch('uuid.uuid4') as mock_uuid:
            # Create a mock UUID object that supports str() and slicing
            mock_uuid_obj = MagicMock()
            mock_uuid_obj.__str__ = MagicMock(return_value="test-job-id-12345678")
            mock_uuid.return_value = mock_uuid_obj

            result = main.create_job(mock_custom_storage, None, None, mock_logger)

            self.assertEqual(result["state"], "running")
            self.assertEqual(result["parameters"]["status"], "active")
            self.assertEqual(result["parameters"]["order_by"], "update_id")
            # First run doesn't have time constraints for fresh start
            self.assertNotIn("modified_ts_lt", result["parameters"])
            self.assertNotIn("modified_ts_gt", result["parameters"])
            # Cold start must omit the cursor entirely (some accounts reject a zero cursor)
            self.assertNotIn("update_id__gt", result["parameters"])
            self.assertNotIn("search_after", result["parameters"])

    def test_create_job_incremental_sync(self):
        """Test create_job for incremental sync (with previous update)."""
        mock_custom_storage = MagicMock()
        mock_logger = MagicMock()
        headers = {"X-CS-APP-ID": "test-app"}

        last_update = {"update_id": "12345"}
        mock_custom_storage.PutObject.return_value = {"status_code": 200}

        with patch('uuid.uuid4') as mock_uuid:
            # Create a mock UUID object that supports str() and slicing
            mock_uuid_obj = MagicMock()
            mock_uuid_obj.__str__ = MagicMock(return_value="test-job-id-12345678")
            mock_uuid.return_value = mock_uuid_obj

            result = main.create_job(mock_custom_storage, last_update, "hash", mock_logger)

            self.assertEqual(result["parameters"]["search_after"], "12345")

    def test_fetch_iocs_from_anomali_success(self):
        """Test fetch_iocs_from_anomali success."""
        mock_api_integrations = MagicMock()
        mock_logger = MagicMock()

        mock_response = {
            "status_code": 200,
            "body": {
                "objects": [
                    {"id": 1, "itype": "ip", "ip": "1.2.3.4"},
                    {"id": 2, "itype": "domain", "value": "evil.com"}
                ],
                "meta": {"total_count": 2, "next": None}
            }
        }

        mock_api_integrations.execute_command_proxy.return_value = mock_response

        params = {"status": "active"}
        iocs, meta = main.fetch_iocs_from_anomali(mock_api_integrations, params, mock_logger)

        self.assertEqual(len(iocs), 2)
        self.assertEqual(meta["total_count"], 2)

        mock_api_integrations.execute_command_proxy.assert_called_once_with(
            definition_id="Anomali API",
            operation_id="Intelligence",
            params={"query": params}
        )

    @patch('main.APIIntegrations')
    @patch('main.CustomStorage')
    @patch('main.check_existing_file_metadata')
    @patch('main.NGSIEM')
    def test_missing_file_recovery_scenario(self, mock_ngsiem_class, mock_check_metadata,
                                            mock_custom_storage_class, mock_api_integrations_class):
        """Missing file recovery clears update_ids only for types that were tracked before."""
        from crowdstrike.foundry.function import Request

        mock_api_integrations = MagicMock()
        mock_ngsiem = MagicMock()
        mock_api_integrations_class.return_value = mock_api_integrations
        mock_ngsiem_class.return_value = mock_ngsiem
        mock_ngsiem.update_lookup_file_entries.return_value = {
            "status_code": 200, "body": {"message": "Entries updated successfully"}
        }

        # A fake update tracker collection keyed by object key, so the test checks
        # what ends up stored, not the order or number of storage calls.
        tracker = {
            "last_update_url": {"update_id": "100"},
            "last_update_email": {"update_id": "101"},
            # All hash types share one tracker key, "last_update_hash".
            "last_update_hash": {"update_id": "102"},
            # ip, domain, and hash_md5 files exist; hash_sha1 and hash_sha256 are missing.
        }
        deleted_keys = []

        def get_object(collection_name, object_key):
            if collection_name == "update_id_tracker" and object_key in tracker:
                return json.dumps(tracker[object_key]).encode("utf-8")
            raise Exception("Object not found")  # pylint: disable=broad-exception-raised

        def delete_object(collection_name, object_key):
            if collection_name == "update_id_tracker":
                deleted_keys.append(object_key)
                tracker.pop(object_key, None)

        mock_custom_storage = MagicMock()
        mock_custom_storage.GetObject.side_effect = get_object
        mock_custom_storage.DeleteObject.side_effect = delete_object
        mock_custom_storage.PutObject.return_value = {"status_code": 200}
        mock_custom_storage_class.return_value = mock_custom_storage

        mock_check_metadata.return_value = {
            "anomali_threatstream_ip.csv",
            "anomali_threatstream_domain.csv",
            "anomali_threatstream_hash_md5.csv",
        }
        mock_api_integrations.execute_command_proxy.return_value = {
            "status_code": 200,
            "body": {
                "objects": [{"id": 1, "itype": "url", "value": "http://evil.com", "update_id": "123"}],
                "meta": {"total_count": 1, "next": None}
            }
        }

        request = Request()
        request.body = {"repository": "search-all"}  # No type filter = all types

        response = main.on_post(request, _config=None, logger=MagicMock())

        self.assertEqual(response.code, 200)
        # url, email, and the shared hash tracker had cursors but files are gone, so those
        # cursors are cleared. The main last_update key is left alone.
        self.assertEqual(set(deleted_keys), {"last_update_email", "last_update_hash", "last_update_url"})
        self.assertNotIn("last_update", deleted_keys)

    @patch('main.APIIntegrations')
    @patch('main.CustomStorage')
    @patch('main.NGSIEM')
    def test_no_valid_iocs_scenario(self, mock_ngsiem_class, mock_custom_storage_class, mock_api_integrations_class):
        """Test scenario where IOCs are fetched but none are valid for processing (lines 1441-1445)."""
        from crowdstrike.foundry.function import Request

        # Setup mocks
        mock_api_integrations = MagicMock()
        mock_custom_storage = MagicMock()
        mock_ngsiem = MagicMock()
        mock_api_integrations_class.return_value = mock_api_integrations
        mock_custom_storage_class.return_value = mock_custom_storage
        mock_ngsiem_class.return_value = mock_ngsiem
        mock_logger = MagicMock()

        # Mock NGSIEM - no existing files found (fresh start) - return 404 dict
        mock_ngsiem.get_file.return_value = {"status_code": 404}
        mock_ngsiem.upload_file.return_value = {
            "status_code": 200,
            "body": {"message": "Success"}
        }

        # Mock API responses - fresh start scenario requires clearing collection data
        # 9 keys: last_update + 8 type-specific (ip, domain, url, email, hash, hash_md5, hash_sha1, hash_sha256)
        mock_custom_storage.DeleteObject.side_effect = [Exception("Not found")] * 9
        # get_last_update_id
        mock_custom_storage.GetObject.side_effect = [
            Exception("Object not found"),
        ]
        # create_job + save_update_id + update_job (cursor saved before completion)
        mock_custom_storage.PutObject.side_effect = [
            {"status_code": 200},          # create_job
            {"status_code": 200},          # save_update_id
            {"status_code": 200},          # update_job (mark as completed)
        ]

        # Return IOCs with unknown/invalid types that can't be processed
        mock_api_integrations.execute_command_proxy.return_value = {
            "status_code": 200,
            "body": {
                "objects": [
                    {"id": 1, "itype": "unknown_type", "value": "some_value", "update_id": "789"},
                    {"id": 2, "itype": "invalid_type", "value": "other_value", "update_id": "790"}
                ],
                "meta": {"total_count": 2, "next": None}
            }
        }

        request = Request()
        request.body = {"repository": "search-all"}

        response = main.on_post(request, _config=None, logger=mock_logger)

        # Should return success but with no files created
        self.assertEqual(response.code, 200)
        self.assertEqual(response.body["message"], "No valid IOCs to process")
        self.assertEqual(response.body["total_iocs"], 2)
        self.assertEqual(response.body["files_created"], 0)
        self.assertNotIn("next", response.body)  # No next field when meta.next is None

    @patch('main.APIIntegrations')
    @patch('main.CustomStorage')
    @patch('main.NGSIEM')
    def test_no_valid_iocs_advances_cursor_with_next(
        self, mock_ngsiem_class, mock_custom_storage_class, mock_api_integrations_class
    ):
        """Test that unsupported IOC types with meta 'next' advances cursor."""
        from crowdstrike.foundry.function import Request

        # Setup mocks
        mock_api_integrations = MagicMock()
        mock_custom_storage = MagicMock()
        mock_ngsiem = MagicMock()
        mock_api_integrations_class.return_value = mock_api_integrations
        mock_custom_storage_class.return_value = mock_custom_storage
        mock_ngsiem_class.return_value = mock_ngsiem
        mock_logger = MagicMock()

        # Mock NGSIEM - no existing files found (fresh start)
        mock_ngsiem.get_file.return_value = {"status_code": 404}

        # Mock API responses - fresh start
        mock_custom_storage.DeleteObject.side_effect = [Exception("Not found")] * 9
        mock_custom_storage.GetObject.side_effect = [
            Exception("Object not found"),
        ]
        # create_job + save_update_id + update_job (cursor saved before completion)
        mock_custom_storage.PutObject.side_effect = [
            {"status_code": 200},          # create_job
            {"status_code": 200},          # save_update_id
            {"status_code": 200},          # update_job (mark as completed)
        ]

        # Return IOCs with unsupported types BUT meta has a valid "next" URL.
        # Use side_effect so the multi-page fetcher sees data on page 1 and
        # an empty page 2 (no next), stopping the loop after one real page.
        mock_api_integrations.execute_command_proxy.side_effect = [
            {
                "status_code": 200,
                "body": {
                    "objects": [
                        {"id": 1, "itype": "unknown_type", "value": "val1", "update_id": "100"},
                        {"id": 2, "itype": "another_unknown", "value": "val2", "update_id": "101"}
                    ],
                    "meta": {
                        "total_count": 1000,
                        "next": "/api/v2/intelligence/?update_id__gt=101&limit=1000"
                    }
                }
            },
            {
                "status_code": 200,
                "body": {
                    "objects": [],
                    "meta": {
                        "total_count": 1000,
                        "next": "/api/v2/intelligence/?update_id__gt=101&limit=1000"
                    }
                }
            },
        ]

        request = Request()
        request.body = {"repository": "search-all"}

        response = main.on_post(request, _config=None, logger=mock_logger)

        # Should return success with 0 files but cursor must advance
        self.assertEqual(response.code, 200)
        self.assertEqual(response.body["files_created"], 0)
        self.assertEqual(response.body["total_iocs"], 2)
        # Critical: "next" field MUST be present so pagination continues
        self.assertIn("next", response.body)
        self.assertEqual(response.body["next"], "101")

        # Critical: the cursor MUST be persisted via save_update_id so a fresh
        # run doesn't re-fetch the same page. Verify a PutObject wrote the
        # update tracker with the advanced update_id (not just the response next).
        save_update_calls = [
            c for c in mock_custom_storage.PutObject.call_args_list
            if c.kwargs.get("collection_name") == main.COLLECTION_UPDATE_TRACKER
        ]
        self.assertEqual(len(save_update_calls), 1, "save_update_id must be called exactly once")
        self.assertEqual(save_update_calls[0].kwargs["body"]["update_id"], "101")

    @patch('main.APIIntegrations')
    @patch('main.CustomStorage')
    @patch('main.NGSIEM')
    def test_no_valid_iocs_advances_cursor_without_meta(
        self, mock_ngsiem_class, mock_custom_storage_class, mock_api_integrations_class
    ):
        """Test cursor still advances when IOCs exist but meta is empty."""
        from crowdstrike.foundry.function import Request

        mock_api_integrations = MagicMock()
        mock_custom_storage = MagicMock()
        mock_ngsiem = MagicMock()
        mock_api_integrations_class.return_value = mock_api_integrations
        mock_custom_storage_class.return_value = mock_custom_storage
        mock_ngsiem_class.return_value = mock_ngsiem
        mock_logger = MagicMock()

        mock_ngsiem.get_file.return_value = {"status_code": 404}
        mock_custom_storage.DeleteObject.side_effect = [Exception("Not found")] * 9
        mock_custom_storage.GetObject.side_effect = [Exception("Object not found")]
        mock_custom_storage.PutObject.side_effect = [
            {"status_code": 200},          # create_job
            {"status_code": 200},          # save_update_id
            {"status_code": 200},          # update_job (mark as completed)
        ]

        # Unsupported types, and meta is empty (API omitted the envelope)
        mock_api_integrations.execute_command_proxy.return_value = {
            "status_code": 200,
            "body": {
                "objects": [
                    {"id": 1, "itype": "unknown_type", "value": "val1", "update_id": "100"},
                    {"id": 2, "itype": "another_unknown", "value": "val2", "update_id": "101"}
                ],
                "meta": {}
            }
        }

        request = Request()
        request.body = {"repository": "search-all"}

        response = main.on_post(request, _config=None, logger=mock_logger)

        self.assertEqual(response.code, 200)
        self.assertEqual(response.body["files_created"], 0)
        # No meta.next, so no "next" token, but the cursor MUST still advance
        self.assertNotIn("next", response.body)
        save_update_calls = [
            c for c in mock_custom_storage.PutObject.call_args_list
            if c.kwargs.get("collection_name") == main.COLLECTION_UPDATE_TRACKER
        ]
        self.assertEqual(len(save_update_calls), 1, "cursor must advance even without meta")
        self.assertEqual(save_update_calls[0].kwargs["body"]["update_id"], "101")

    @patch('main.APIIntegrations')
    @patch('main.CustomStorage')
    def test_api_error_handling(self, mock_custom_storage_class, mock_api_integrations_class):
        """Test API error handling in fetch_iocs_from_anomali (lines 552-556)."""
        from crowdstrike.foundry.function import Request

        # Setup mocks
        mock_api_integrations = MagicMock()
        mock_custom_storage = MagicMock()
        mock_api_integrations_class.return_value = mock_api_integrations
        mock_custom_storage_class.return_value = mock_custom_storage
        mock_logger = MagicMock()

        # Mock collection operations to succeed
        mock_custom_storage.GetObject.side_effect = [
            Exception("Object not found"),  # get_last_update_id
        ]
        mock_custom_storage.PutObject.side_effect = [
            {"status_code": 200},  # create_job
            {"status_code": 200},  # update_job (mark as failed)
        ]

        # Simulate API integration throwing an exception after retries
        mock_api_integrations.execute_command_proxy.side_effect = Exception("Network timeout")

        request = Request()
        request.body = {"repository": "search-all"}

        response = main.on_post(request, _config=None, logger=mock_logger)

        # Should return 500 error
        self.assertEqual(response.code, 500)
        self.assertEqual(len(response.errors), 1)
        # Check that error message contains relevant information about the network timeout
        error_message = str(response.errors[0].message).lower()
        self.assertTrue("network timeout" in error_message or "internal error" in error_message)

    def test_csv_processing_error_handling(self):
        """Test error handling when CSV processing fails (line 848-850 area)."""
        import tempfile

        mock_logger = MagicMock()

        # Test with existing file that has invalid CSV data
        existing_files = {
            "anomali_threatstream_ip.csv"
        }

        iocs = [
            {
                "itype": "ip",
                "ip": "1.2.3.4",
                "confidence": 90,
                "threat_type": "malware",
                "meta": {"severity": "high"},
                "source": "test",
                "tags": [],
                "expiration_ts": ""
            }
        ]

        # This should handle the CSV parsing error gracefully
        with tempfile.TemporaryDirectory() as temp_dir:
            csv_files, stats = main.process_iocs_to_csv(iocs, temp_dir, existing_files, mock_logger)

            # Should create file despite existing invalid CSV (starts fresh)
            self.assertEqual(len(csv_files), 1)
            self.assertEqual(stats['files_with_new_data'], 1)

            # Verify that the function completed without errors despite invalid existing CSV

    def test_fetch_iocs_from_anomali_error(self):
        """Test fetch_iocs_from_anomali error handling."""
        mock_api_integrations = MagicMock()
        mock_logger = MagicMock()

        mock_response = {
            "status_code": 400,
            "body": {"errors": ["Bad request"]}
        }

        mock_api_integrations.execute_command_proxy.return_value = mock_response

        with self.assertRaises(main.APIIntegrationError) as ctx:
            main.fetch_iocs_from_anomali(mock_api_integrations, {}, mock_logger)

        self.assertEqual(str(ctx.exception), "API call failed with status 400: ['Bad request']")
        # A 400 won't fix itself, so it isn't retried.
        self.assertEqual(mock_api_integrations.execute_command_proxy.call_count, 1)

    def test_process_iocs_to_csv_ip_type(self):
        """Test process_iocs_to_csv with IP IOCs."""
        mock_logger = MagicMock()

        iocs = [
            {
                "itype": "ip",
                "ip": "1.2.3.4",
                "confidence": 90,
                "threat_type": "malware",
                "meta": {"severity": "high"},
                "source": "test",
                "tags": [{"name": "botnet"}, {"name": "c2"}],
                "expiration_ts": "2024-12-31T23:59:59Z"
            }
        ]

        with tempfile.TemporaryDirectory() as temp_dir:
            csv_files, stats = main.process_iocs_to_csv(iocs, temp_dir, {}, mock_logger)

            self.assertEqual(len(csv_files), 1)
            self.assertTrue(csv_files[0].endswith("anomali_threatstream_ip.csv"))

            # Check statistics
            self.assertEqual(stats['total_new_iocs'], 1)
            self.assertEqual(stats['total_duplicates_removed'], 0)
            self.assertEqual(stats['files_with_new_data'], 1)

            # Verify CSV content
            with open(csv_files[0], 'r', encoding='utf-8') as f:
                reader = csv.DictReader(f)
                rows = list(reader)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["destination.ip"], "1.2.3.4")
            self.assertEqual(rows[0]["confidence"], "90")
            self.assertEqual(rows[0]["tags"], "botnet,c2")

    def test_process_iocs_to_csv_domain_type(self):
        """Test process_iocs_to_csv with domain IOCs."""
        mock_logger = MagicMock()

        iocs = [
            {
                "itype": "domain",
                "value": "evil.com",
                "confidence": 85,
                "threat_type": "phishing",
                "meta": {"severity": "medium"},
                "source": "test",
                "tags": [],
                "expiration_ts": ""
            }
        ]

        with tempfile.TemporaryDirectory() as temp_dir:
            csv_files, stats = main.process_iocs_to_csv(iocs, temp_dir, {}, mock_logger)

            self.assertEqual(len(csv_files), 1)
            self.assertTrue(csv_files[0].endswith("anomali_threatstream_domain.csv"))

            # Verify CSV content
            with open(csv_files[0], 'r', encoding='utf-8') as f:
                reader = csv.DictReader(f)
                rows = list(reader)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["dns.domain.name"], "evil.com")
            self.assertEqual(rows[0]["tags"], "")

    def test_process_iocs_to_csv_itype_mapping(self):
        """Test process_iocs_to_csv with IOC type mapping."""
        mock_logger = MagicMock()

        iocs = [
            {"itype": "mal_ip", "ip": "1.2.3.4", "confidence": 90},
            {"itype": "c2_domain", "value": "evil.com", "confidence": 85},
            {"itype": "apt_md5", "value": "d41d8cd98f00b204e9800998ecf8427e", "confidence": 95}
        ]

        with tempfile.TemporaryDirectory() as temp_dir:
            csv_files, stats = main.process_iocs_to_csv(iocs, temp_dir, {}, mock_logger)

            self.assertEqual(len(csv_files), 3)
            filenames = [os.path.basename(f) for f in csv_files]
            self.assertIn("anomali_threatstream_ip.csv", filenames)
            self.assertIn("anomali_threatstream_domain.csv", filenames)
            self.assertIn("anomali_threatstream_hash_md5.csv", filenames)

    def test_process_iocs_to_csv_unknown_type(self):
        """Test process_iocs_to_csv with unknown IOC type."""
        mock_logger = MagicMock()

        iocs = [
            {"itype": "unknown_type", "value": "test", "confidence": 90}
        ]

        with tempfile.TemporaryDirectory() as temp_dir:
            csv_files, stats = main.process_iocs_to_csv(iocs, temp_dir, {}, mock_logger)

            self.assertEqual(len(csv_files), 0)
            mock_logger.warning.assert_called()

    def test_process_iocs_to_csv_compromised_email(self):
        """Test process_iocs_to_csv normalizes compromised_email to email type."""
        mock_logger = MagicMock()

        iocs = [
            {"itype": "compromised_email", "value": "victim@example.com",
             "confidence": 80, "threat_type": "compromised", "source": "anomali",
             "tags": [], "expiration_ts": "", "meta": {}}
        ]

        with tempfile.TemporaryDirectory() as temp_dir:
            csv_files, stats = main.process_iocs_to_csv(iocs, temp_dir, {}, mock_logger)

            self.assertEqual(len(csv_files), 1)
            filename = os.path.basename(csv_files[0])
            self.assertEqual(filename, "anomali_threatstream_email.csv")

            with open(csv_files[0], 'r') as f:
                content = f.read()
            self.assertIn("email.sender.address", content)
            self.assertIn("victim@example.com", content)

    @patch('main.NGSIEM')
    def test_upload_csv_files_to_ngsiem_success(self, mock_ngsiem_class):
        """Test upload_csv_files_to_ngsiem success."""
        mock_ngsiem = MagicMock()
        mock_ngsiem_class.return_value = mock_ngsiem
        mock_logger = MagicMock()

        mock_ngsiem.upload_file.return_value = {
            "status_code": 200,
            "body": {"message": "Success"}
        }

        with tempfile.NamedTemporaryFile(suffix='.csv', delete=False) as temp_file:
            temp_file.write(b"test,data\n1,2")
            temp_file.flush()

            try:
                results = main.upload_csv_files_to_ngsiem([temp_file.name], "search-all", mock_logger)

                self.assertEqual(len(results), 1)
                self.assertEqual(results[0]["status"], "success")

                mock_ngsiem.upload_file.assert_called_once_with(
                    lookup_file=temp_file.name,
                    repository="search-all"
                )
            finally:
                os.unlink(temp_file.name)

    @patch('main.NGSIEM')
    def test_upload_csv_files_to_ngsiem_error(self, mock_ngsiem_class):
        """Test upload_csv_files_to_ngsiem error handling."""
        mock_ngsiem = MagicMock()
        mock_ngsiem_class.return_value = mock_ngsiem
        mock_logger = MagicMock()

        mock_ngsiem.upload_file.return_value = {
            "status_code": 400,
            "body": {"errors": ["Upload failed"]}
        }

        with tempfile.NamedTemporaryFile(suffix='.csv', delete=False) as temp_file:
            try:
                results = main.upload_csv_files_to_ngsiem([temp_file.name], "search-all", mock_logger)

                self.assertEqual(len(results), 1)
                self.assertEqual(results[0]["status"], "error")
                self.assertIn("Upload failed", results[0]["message"])
            finally:
                os.unlink(temp_file.name)

    @patch('main.APIIntegrations')
    @patch('main.CustomStorage')
    def test_on_post_success_minimal(self, mock_custom_storage_class, mock_api_integrations_class):
        """Test successful POST request with minimal parameters."""
        # Setup mocks
        mock_api_integrations = MagicMock()
        mock_custom_storage = MagicMock()
        mock_api_integrations_class.return_value = mock_api_integrations
        mock_custom_storage_class.return_value = mock_custom_storage
        mock_logger = MagicMock()

        # Mock API harness commands for type-specific sync:
        # When type is provided but no existing files found, triggers fresh start
        mock_custom_storage.GetObject.side_effect = [
            Exception("Object not found"),  # get_last_update_id (not found - expected)
        ]
        mock_custom_storage.PutObject.side_effect = [
            {"status_code": 200},          # create_job
            {"status_code": 200},          # save_update_id
            {"status_code": 200},          # update_job (completed)
        ]

        # Mock Anomali API response
        mock_api_integrations.execute_command_proxy.return_value = {
            "status_code": 200,
            "body": {
                "objects": [
                    {
                        "itype": "ip",
                        "ip": "1.2.3.4",
                        "confidence": 90,
                        "threat_type": "malware",
                        "meta": {"severity": "high"},
                        "source": "test",
                        "tags": [],
                        "expiration_ts": "",
                        "update_id": "12345"
                    }
                ],
                "meta": {"total_count": 1, "next": None}
            }
        }

        with patch('main.NGSIEM') as mock_ngsiem_class:
            mock_ngsiem = MagicMock()
            mock_ngsiem_class.return_value = mock_ngsiem
            # Mock that no existing files are found initially (return 404 dict)
            mock_ngsiem.get_file.return_value = {"status_code": 404}
            mock_ngsiem.upload_file.return_value = {
                "status_code": 200,
                "body": {"message": "Success"}
            }

            request = Request()
            request.body = {"type": "ip"}  # Add type to avoid fresh start

            response = main.on_post(request, _config=None, logger=mock_logger)

            self.assertEqual(response.code, 200)
            self.assertEqual(response.body["total_iocs"], 1)
            self.assertEqual(response.body["files_created"], 1)
            self.assertEqual(len(response.body["upload_results"]), 1)
            # No next field when pagination complete
            self.assertNotIn("next", response.body)

    @patch('main.APIIntegrations')
    @patch('main.CustomStorage')
    def test_on_post_no_iocs_found(self, mock_custom_storage_class, mock_api_integrations_class):
        """Test POST request when no IOCs are found."""
        # Setup mocks
        mock_api_integrations = MagicMock()
        mock_custom_storage = MagicMock()
        mock_api_integrations_class.return_value = mock_api_integrations
        mock_custom_storage_class.return_value = mock_custom_storage
        mock_logger = MagicMock()

        # Mock API harness commands for type-specific sync:
        # 1. get_last_update_id calls GetObject - should fail (no previous update)
        # 2. create_job calls PutObject (success)
        # 3. update_job calls PutObject (success for completion)
        # Note: clear_update_id_for_type is no longer called when files are missing
        # (the update_id tracks API progress, not file existence)
        mock_custom_storage.GetObject.side_effect = [
            Exception("Object not found"),  # GetObject for last update (not found - expected)
        ]
        mock_custom_storage.PutObject.side_effect = [
            {"status_code": 200},          # PutObject for create_job
            {"status_code": 200},          # PutObject for update_job (completed)
        ]

        # Mock Anomali API response with no objects
        mock_api_integrations.execute_command_proxy.return_value = {
            "status_code": 200,
            "body": {
                "objects": [],
                "meta": {"total_count": 0, "next": None}
            }
        }

        with patch('main.NGSIEM') as mock_ngsiem_class, \
             patch('uuid.uuid4') as mock_uuid:
            mock_ngsiem = MagicMock()
            mock_ngsiem_class.return_value = mock_ngsiem
            # Mock that no existing files are found (return 404 dict)
            mock_ngsiem.get_file.return_value = {"status_code": 404}

            # Mock UUID for job creation
            mock_uuid_obj = MagicMock()
            mock_uuid_obj.__str__ = MagicMock(return_value="test-job-id-12345678")
            mock_uuid.return_value = mock_uuid_obj

            request = Request()
            request.body = {"repository": "test-repo", "type": "ip"}  # Add type to avoid fresh start

            response = main.on_post(request, _config=None, logger=mock_logger)

            self.assertEqual(response.code, 200)
            self.assertEqual(response.body["message"], "No IOCs found matching criteria")
            # No next field when pagination complete
            self.assertNotIn("next", response.body)

    @patch('main.APIIntegrations')
    @patch('main.CustomStorage')
    def test_on_post_anomali_api_error(self, mock_custom_storage_class, mock_api_integrations_class):
        """Test POST request when Anomali API returns error."""
        # Setup mocks
        mock_api_integrations = MagicMock()
        mock_custom_storage = MagicMock()
        mock_api_integrations_class.return_value = mock_api_integrations
        mock_custom_storage_class.return_value = mock_custom_storage
        mock_logger = MagicMock()

        # Mock get_last_update_id (no previous update) - GetObject raises exception
        mock_custom_storage.GetObject.side_effect = [
            Exception("Object not found"),  # GetObject for last update (not found)
        ]
        mock_custom_storage.PutObject.side_effect = [
            {"status_code": 200},  # PutObject for create_job
            {"status_code": 200},  # PutObject for update_job (failed)
        ]

        # Mock Anomali API error
        mock_api_integrations.execute_command_proxy.return_value = {
            "status_code": 401,
            "body": {"errors": ["Authentication failed"]}
        }

        with patch('uuid.uuid4') as mock_uuid:
            # Create a mock UUID object that supports str() and slicing
            mock_uuid_obj = MagicMock()
            mock_uuid_obj.__str__ = MagicMock(return_value="test-job-id-12345678")
            mock_uuid.return_value = mock_uuid_obj

            request = Request()
            request.body = {}

            response = main.on_post(request, _config=None, logger=mock_logger)

            self.assertEqual(response.code, 500)
            self.assertEqual(len(response.errors), 1)
            self.assertIn("Internal error", response.errors[0].message)

    def test_comma_separated_types_error(self):
        """Test POST request with comma-separated types returns error."""
        from crowdstrike.foundry.function import Request

        request = Request()
        request.body = {"type": "ip,domain"}  # Comma-separated types should error

        mock_logger = MagicMock()
        response = main.on_post(request, _config=None, logger=mock_logger)

        self.assertEqual(response.code, 400)
        self.assertEqual(len(response.errors), 1)
        self.assertIn("Comma-delimited types not supported", response.errors[0].message)
        self.assertIn("Use no type filter to get all types", response.errors[0].message)
        self.assertIn("Supported types:", response.errors[0].message)

    @patch('main.APIIntegrations')
    @patch('main.CustomStorage')
    def test_on_post_rate_limiting_retry(self, mock_custom_storage_class, mock_api_integrations_class):
        """Test POST request with rate limiting that succeeds on retry."""
        # Setup mocks
        mock_api_integrations = MagicMock()
        mock_custom_storage = MagicMock()
        mock_api_integrations_class.return_value = mock_api_integrations
        mock_custom_storage_class.return_value = mock_custom_storage
        mock_logger = MagicMock()

        # Mock API harness commands - need collection operations for type-specific sync
        mock_custom_storage.GetObject.side_effect = [
            Exception("Object not found"),  # get_last_update_id (not found)
        ]
        mock_custom_storage.PutObject.side_effect = [
            {"status_code": 200},          # create_job
            {"status_code": 200},          # save_update_id
            {"status_code": 200},          # update_job (completed)
        ]

        # Mock rate limit on first call, success on second
        mock_api_integrations.execute_command_proxy.side_effect = [
            {
                "status_code": 429,
                "body": {"errors": "Rate limit exceeded"}
            },
            {
                "status_code": 200,
                "body": {
                    "objects": [
                        {
                            "itype": "ip",
                            "ip": "1.2.3.4",
                            "confidence": 90,
                            "threat_type": "malware",
                            "meta": {"severity": "high"},
                            "source": "test",
                            "tags": [],
                            "expiration_ts": "",
                            "update_id": "12345"
                        }
                    ],
                    "meta": {"total_count": 1, "next": None}
                }
            }
        ]

        with patch('main.NGSIEM') as mock_ngsiem_class, \
             patch('main.time.sleep') as mock_sleep:
            mock_ngsiem = MagicMock()
            mock_ngsiem_class.return_value = mock_ngsiem
            # Mock that no existing files are found (return 404 dict)
            mock_ngsiem.get_file.return_value = {"status_code": 404}
            mock_ngsiem.upload_file.return_value = {
                "status_code": 200,
                "body": {"message": "Success"}
            }

            request = Request()
            request.body = {"type": "ip"}

            response = main.on_post(request, _config=None, logger=mock_logger)

            self.assertEqual(response.code, 200)
            self.assertEqual(response.body["total_iocs"], 1)
            # Verify retry happened
            self.assertEqual(mock_api_integrations.execute_command_proxy.call_count, 2)
            mock_sleep.assert_called()

    def test_fetch_iocs_rate_limit_max_retries(self):
        """Test fetch_iocs_from_anomali when rate limit exceeds max retries."""
        mock_api_integrations = MagicMock()
        mock_logger = MagicMock()

        # Mock consistent rate limiting
        mock_api_integrations.execute_command_proxy.return_value = {
            "status_code": 429,
            "body": {"errors": "Rate limit exceeded"}
        }

        with patch('main.time.sleep'):
            with self.assertRaises(main.APIIntegrationError) as context:
                main.fetch_iocs_from_anomali(mock_api_integrations, {}, mock_logger, max_retries=2)

            self.assertIn("Rate limit exceeded after 2 retries", str(context.exception))

    def test_fetch_iocs_retry_after_header_integer(self):
        """Test fetch_iocs_from_anomali respects Retry-After header with integer seconds."""
        mock_api_integrations = MagicMock()
        mock_logger = MagicMock()

        # Mock rate limiting with Retry-After header (integer seconds)
        mock_api_integrations.execute_command_proxy.side_effect = [
            {
                "status_code": 429,
                "headers": {"Retry-After": "30"},
                "body": {"errors": "Rate limit exceeded"}
            },
            {
                "status_code": 200,
                "body": {
                    "objects": [{"id": 1, "itype": "ip", "ip": "1.2.3.4"}],
                    "meta": {"total_count": 1, "next": None}
                }
            }
        ]

        with patch('main.time.sleep') as mock_sleep:
            iocs, meta = main.fetch_iocs_from_anomali(mock_api_integrations, {}, mock_logger, max_retries=1)

            self.assertEqual(len(iocs), 1)
            # Verify it used the Retry-After value (30 seconds)
            mock_sleep.assert_called_once_with(30)

    def test_fetch_iocs_retry_after_header_invalid_fallback(self):
        """Test fetch_iocs_from_anomali falls back to exponential backoff for invalid Retry-After."""
        mock_api_integrations = MagicMock()
        mock_logger = MagicMock()

        # Mock rate limiting with invalid Retry-After header (HTTP date string that can't be parsed)
        mock_api_integrations.execute_command_proxy.side_effect = [
            {
                "status_code": 429,
                "headers": {"Retry-After": "Wed, 21 Oct 2024 07:28:00 GMT"},
                "body": {"errors": "Rate limit exceeded"}
            },
            {
                "status_code": 200,
                "body": {
                    "objects": [{"id": 1, "itype": "ip", "ip": "1.2.3.4"}],
                    "meta": {"total_count": 1, "next": None}
                }
            }
        ]

        with patch('main.time.sleep') as mock_sleep, \
             patch('main.random.uniform', return_value=1.0):
            iocs, meta = main.fetch_iocs_from_anomali(mock_api_integrations, {}, mock_logger, max_retries=1)

            self.assertEqual(len(iocs), 1)
            # Verify it fell back to exponential backoff: 5 * (2 ** 0) + 1.0 = 6.0
            mock_sleep.assert_called_once_with(6.0)

    def test_fetch_iocs_retry_after_header_missing(self):
        """Test fetch_iocs_from_anomali uses exponential backoff when Retry-After is missing."""
        mock_api_integrations = MagicMock()
        mock_logger = MagicMock()

        # Mock rate limiting without Retry-After header
        mock_api_integrations.execute_command_proxy.side_effect = [
            {
                "status_code": 429,
                "body": {"errors": "Rate limit exceeded"}
            },
            {
                "status_code": 200,
                "body": {
                    "objects": [{"id": 1, "itype": "ip", "ip": "1.2.3.4"}],
                    "meta": {"total_count": 1, "next": None}
                }
            }
        ]

        with patch('main.time.sleep') as mock_sleep, \
             patch('main.random.uniform', return_value=1.5):
            iocs, meta = main.fetch_iocs_from_anomali(mock_api_integrations, {}, mock_logger, max_retries=1)

            self.assertEqual(len(iocs), 1)
            # Verify exponential backoff: 5 * (2 ** 0) + 1.5 = 6.5
            mock_sleep.assert_called_once_with(6.5)

    def test_process_iocs_with_existing_file_merge(self):
        """Test process_iocs_to_csv with existing file merge and deduplication (disk-based path)."""
        mock_logger = MagicMock()

        new_iocs = [
            {
                "itype": "ip",
                "ip": "1.2.3.4",  # Duplicate IP
                "confidence": 90,
                "threat_type": "malware",
                "meta": {"severity": "high"},
                "source": "test",
                "tags": [],
                "expiration_ts": ""
            },
            {
                "itype": "ip",
                "ip": "5.6.7.8",  # New IP
                "confidence": 85,
                "threat_type": "botnet",
                "meta": {"severity": "medium"},
                "source": "test2",
                "tags": [],
                "expiration_ts": ""
            }
        ]

        with tempfile.TemporaryDirectory() as temp_dir:
            # Write existing file to a real temp path for disk-based merge
            existing_file_path = os.path.join(temp_dir, "existing_anomali_threatstream_ip.csv")
            with open(existing_file_path, 'w', encoding='utf-8') as f:
                f.write("destination.ip,confidence,threat_type,severity,source,tags,expiration_ts\n")
                f.write("1.2.3.4,95,existing,,original,tag1,2024-12-31T23:59:59Z\n")

            existing_files = {
                "anomali_threatstream_ip.csv"
            }

            csv_files, stats = main.process_iocs_to_csv(new_iocs, temp_dir, existing_files, mock_logger)

            self.assertEqual(len(csv_files), 1)

            # Verify merge and deduplication (new data takes precedence)
            with open(csv_files[0], 'r', encoding='utf-8') as f:
                reader = csv.DictReader(f)
                rows = list(reader)
            self.assertEqual(len(rows), 2)  # Original + new unique IP

            # Find rows by IP
            rows_by_ip = {row["destination.ip"]: row for row in rows}

            # Verify latest entry is preserved (new data takes precedence)
            self.assertEqual(rows_by_ip["1.2.3.4"]["confidence"], "90")  # Latest value
            self.assertEqual(rows_by_ip["1.2.3.4"]["source"], "test")  # Latest value

            # Verify new IP was added
            self.assertIn("5.6.7.8", rows_by_ip)

    @patch('main.time.sleep')
    @patch('main.NGSIEM')
    def test_upload_csv_files_500_error_retries_then_fails(self, mock_ngsiem_class, mock_sleep):  # pylint: disable=unused-argument
        """Test upload retries on 500 then reports error after exhausting retries."""
        mock_ngsiem = MagicMock()
        mock_ngsiem_class.return_value = mock_ngsiem
        mock_logger = MagicMock()

        # All calls return 500
        mock_ngsiem.upload_file.return_value = {
            "status_code": 500,
            "body": {
                "errors": [
                    {"message": "Internal server error"}
                ]
            }
        }

        with tempfile.NamedTemporaryFile(suffix='.csv', delete=False) as temp_file:
            temp_file.write(b"test,data\n1,2")
            temp_file.flush()

            try:
                results = main.upload_csv_files_to_ngsiem([temp_file.name], "search-all", mock_logger)

                self.assertEqual(len(results), 1)
                self.assertEqual(results[0]["status"], "error")
                self.assertIn("HTTP 500", results[0]["message"])
            finally:
                os.unlink(temp_file.name)

    def test_clear_collection_data_success(self):
        """Test clear_collection_data functionality."""
        mock_custom_storage = MagicMock()
        mock_logger = MagicMock()
        headers = {"X-CS-APP-ID": "test-app"}

        # Mock successful deletion responses
        mock_custom_storage.DeleteObject.side_effect = [
            Exception("Object not found"),  # last_update (not found - OK)
            {"status_code": 200},          # last_update_ip
            {"status_code": 200},          # last_update_domain
            {"status_code": 200},          # last_update_url
            {"status_code": 200},          # last_update_email
            {"status_code": 200},          # last_update_hash
            {"status_code": 200},          # last_update_hash_md5
            {"status_code": 200},          # last_update_hash_sha1
            {"status_code": 200},          # last_update_hash_sha256
        ]

        # Should not raise exception
        main.clear_collection_data(mock_custom_storage, mock_logger)

        # Every tracker key is deleted from the update tracker collection: the main
        # last_update key plus one per type, including the legacy shared "hash" key.
        deleted = [c.kwargs for c in mock_custom_storage.DeleteObject.call_args_list]
        self.assertEqual(
            deleted,
            [{"collection_name": "update_id_tracker", "object_key": key} for key in [
                "last_update", "last_update_ip", "last_update_domain", "last_update_url",
                "last_update_email", "last_update_hash", "last_update_hash_md5",
                "last_update_hash_sha1", "last_update_hash_sha256",
            ]]
        )

    @patch('main.time.sleep')
    def test_save_update_id_error_handling(self, mock_sleep):  # pylint: disable=unused-argument
        """Test save_update_id error handling."""
        mock_custom_storage = MagicMock()
        mock_logger = MagicMock()
        headers = {"X-CS-APP-ID": "test-app"}

        update_data = {"update_id": "12345"}
        mock_custom_storage.PutObject.return_value = {"status_code": 500}

        with self.assertRaises(main.AnomaliFunctionError):
            main.save_update_id(mock_custom_storage, update_data, "ip", mock_logger)

    def test_update_job_success(self):
        """Test update_job success."""
        mock_custom_storage = MagicMock()
        mock_logger = MagicMock()
        headers = {"X-CS-APP-ID": "test-app"}

        job = {"id": "test-job", "state": "completed"}
        mock_custom_storage.PutObject.return_value = {"status_code": 200}

        main.update_job(mock_custom_storage, job, mock_logger)

        mock_custom_storage.PutObject.assert_called_once_with(body=job,
                                                       collection_name="ingest_jobs",
                                                       object_key="test-job")

    def test_ioc_type_mappings_completeness(self):
        """Test that all IOC type mappings are complete."""
        for _, mapping in main.IOC_TYPE_MAPPINGS.items():
            self.assertIn('columns', mapping)
            self.assertIn('primary_field', mapping)
            self.assertEqual(len(mapping['columns']), 7)  # Should have 7 columns
            self.assertIn('confidence', mapping['columns'])
            self.assertIn('threat_type', mapping['columns'])
            self.assertIn('severity', mapping['columns'])
            self.assertIn('source', mapping['columns'])
            self.assertIn('tags', mapping['columns'])
            self.assertIn('expiration_ts', mapping['columns'])

    @patch('main.APIIntegrations')
    @patch('main.CustomStorage')
    def test_no_iocs_returns_no_next_field(self, mock_custom_storage_class, mock_api_integrations_class):
        """Test that when no IOCs are found, next field is omitted from response."""
        # Setup mocks
        mock_api_integrations = MagicMock()
        mock_custom_storage = MagicMock()
        mock_api_integrations_class.return_value = mock_api_integrations
        mock_custom_storage_class.return_value = mock_custom_storage
        mock_logger = MagicMock()

        # Mock API harness calls:
        # 1. get_last_update_id calls GetObject (not found)
        # 2. create_job calls PutObject (success)
        # 3. update_job calls PutObject (success for completion)
        # Note: clear_update_id_for_type is no longer called when files are missing
        # (the update_id tracks API progress, not file existence)
        mock_custom_storage.GetObject.side_effect = [
            Exception("Object not found"),  # GetObject for last update (not found)
        ]
        mock_custom_storage.PutObject.side_effect = [
            {"status_code": 200},          # PutObject for create_job
            {"status_code": 200},          # PutObject for update_job (completed)
        ]

        # Mock Anomali API response with no objects
        mock_api_integrations.execute_command_proxy.return_value = {
            "status_code": 200,
            "body": {
                "objects": [],  # No IOCs
                "meta": {"total_count": 0, "next": None}
            }
        }

        with patch('main.NGSIEM') as mock_ngsiem_class, \
             patch('uuid.uuid4') as mock_uuid:
            mock_ngsiem = MagicMock()
            mock_ngsiem_class.return_value = mock_ngsiem
            # Return 404 dict for file not found (instead of exception)
            mock_ngsiem.get_file.return_value = {"status_code": 404}

            # Mock UUID for job creation
            mock_uuid_obj = MagicMock()
            mock_uuid_obj.__str__ = MagicMock(return_value="test-job-id-12345678")
            mock_uuid.return_value = mock_uuid_obj

            request = Request()
            request.body = {"repository": "test-repo", "type": "ip"}

            response = main.on_post(request, _config=None, logger=mock_logger)

            # Verify response structure
            self.assertEqual(response.code, 200)
            self.assertEqual(response.body["message"], "No IOCs found matching criteria")
            self.assertEqual(response.body["total_iocs"], 0)
            self.assertEqual(response.body["files_created"], 0)

            # Critical test: verify next field is omitted when pagination complete
            self.assertNotIn("next", response.body)

            # Verify JSON serialization doesn't include next field
            import json
            json_response = json.dumps(response.body)
            self.assertNotIn('"next"', json_response)

    @patch.dict(os.environ, {"APP_ID": "test-app"})
    @patch('main.NGSIEM')
    @patch('main.APIIntegrations')
    @patch('main.CustomStorage')
    def test_on_post_sends_app_id_header(self, mock_custom_storage_class, mock_api_integrations_class, mock_ngsiem_class):
        """Test that APP_ID is sent as X-CS-APP-ID on API Integration and collection calls."""
        mock_custom_storage = mock_custom_storage_class.return_value
        mock_custom_storage.GetObject.side_effect = Exception("Object not found")
        mock_custom_storage.PutObject.return_value = {"status_code": 200}
        mock_api_integrations_class.return_value.execute_command_proxy.return_value = {
            "status_code": 200,
            "body": {"objects": [], "meta": {"total_count": 0, "next": None}}
        }
        mock_ngsiem_class.return_value.get_file.return_value = {"status_code": 404}

        request = Request()
        request.body = {"repository": "test-repo", "type": "ip"}
        response = main.on_post(request, _config=None, logger=MagicMock())

        self.assertEqual(response.code, 200)
        mock_api_integrations_class.assert_called_once_with(ext_headers={"X-CS-APP-ID": "test-app"})
        mock_custom_storage_class.assert_called_once_with(ext_headers={"X-CS-APP-ID": "test-app"})

    def test_extract_next_token_from_meta_variations(self):
        """Test extract_next_token_from_meta with different URL parameter variations."""
        mock_logger = MagicMock()

        test_cases = [
            # search_after parameter (highest priority)
            ({
                "next": "https://api.example.com/v1/intelligence/?search_after=12345&limit=1000"
            }, [{"update_id": "999"}], "12345"),

            # update_id__gt parameter
            ({
                "next": "https://api.example.com/v1/intelligence/?update_id__gt=67890&limit=1000"
            }, [{"update_id": "999"}], "67890"),

            # from_update_id parameter
            ({
                "next": "https://api.example.com/v1/intelligence/?from_update_id=11111&limit=1000"
            }, [{"update_id": "999"}], "11111"),

            # Fallback to last IOC update_id when no recognized parameters
            ({
                "next": "https://api.example.com/v1/intelligence/?some_other_param=xyz&limit=1000"
            }, [{"update_id": "fallback_id"}], "fallback_id"),

            # No next URL - should return None
            ({}, [{"update_id": "999"}], None),

            # Empty IOCs - should return None
            ({"next": "https://api.example.com/v1/intelligence/?search_after=12345"}, [], None),
        ]

        for meta, iocs, expected_result in test_cases:
            result = main.extract_next_token_from_meta(meta, iocs, mock_logger)
            self.assertEqual(result, expected_result)

    def test_extract_next_token_url_parsing_error(self):
        """Test extract_next_token_from_meta with URL parsing errors."""
        mock_logger = MagicMock()

        # Test with URL that has no recognized parameters (not an error, just fallback behavior)
        meta = {"next": "https://api.example.com/v1/intelligence/?unknown_param=xyz&limit=1000"}
        iocs = [{"update_id": "fallback_123"}]

        # The function should use fallback (last IOC's update_id) when no recognized parameters found
        result = main.extract_next_token_from_meta(meta, iocs, mock_logger)

        # Should fallback to last IOC's update_id
        self.assertEqual(result, "fallback_123")
        # Should have info log about fallback, but no warning since no actual parsing error occurred
        mock_logger.info.assert_called_with("More data available - next pagination token (fallback): fallback_123")

    def test_format_elapsed_time(self):
        """Test format_elapsed_time helper function."""
        # Test seconds only
        self.assertEqual(main.format_elapsed_time(30.5), "30.5s")
        self.assertEqual(main.format_elapsed_time(59.9), "59.9s")

        # Test minutes and seconds
        self.assertEqual(main.format_elapsed_time(60.0), "1m 0.0s")
        self.assertEqual(main.format_elapsed_time(65.3), "1m 5.3s")
        self.assertEqual(main.format_elapsed_time(125.7), "2m 5.7s")

    def test_exception_classes(self):
        """Test custom exception classes."""
        # Test base exception
        base_error = main.AnomaliFunctionError("Base error")
        self.assertEqual(str(base_error), "Base error")
        self.assertIsInstance(base_error, Exception)

        # Test collection error
        collection_error = main.CollectionError("Collection failed")
        self.assertEqual(str(collection_error), "Collection failed")
        self.assertIsInstance(collection_error, main.AnomaliFunctionError)

        # Test API integration error
        api_error = main.APIIntegrationError("API failed")
        self.assertEqual(str(api_error), "API failed")
        self.assertIsInstance(api_error, main.AnomaliFunctionError)

        # Test job error
        job_error = main.JobError("Job failed")
        self.assertEqual(str(job_error), "Job failed")
        self.assertIsInstance(job_error, main.AnomaliFunctionError)

    def test_build_query_params_error_handling(self):
        """Test build_query_params error handling with fallback case."""
        mock_api_client = MagicMock()
        mock_headers = {}
        mock_logger = MagicMock()

        # With the new architecture, build_query_params uses the fallback case
        # only when no job is provided. Test the error handling in that case
        result = main.build_query_params(
            None, "active", "ip", 1000, mock_api_client, mock_headers, mock_logger, None
        )

        # Should still work with fallback parameters (cursor omitted on cold start)
        self.assertNotIn("update_id__gt", result)
        self.assertNotIn("search_after", result)
        self.assertEqual(result["type"], "ip")
        self.assertEqual(result["status"], "active")

    def test_create_job_error_handling(self):
        """Test create_job with PutObject failure."""
        mock_api_client = MagicMock()
        mock_headers = {"X-CS-APP-ID": "test-app"}
        mock_logger = MagicMock()

        # Mock PutObject to return error status
        mock_api_client.PutObject.return_value = {"status_code": 500}

        with self.assertRaises(main.JobError):
            main.create_job(mock_api_client, None, "ip", mock_logger)

    def test_build_query_params_no_job_no_update(self):
        """Test build_query_params when no job exists and no saved update_id."""
        mock_api_client = MagicMock()
        mock_headers = {}
        mock_logger = MagicMock()

        # Mock get_last_update_id to return None (no saved update)
        with patch('main.get_last_update_id', return_value=None):
            result = main.build_query_params(
                None, "active", "ip", 1000, mock_api_client, mock_headers, mock_logger, None
            )

            # Should omit the cursor when no saved update_id (cold start)
            self.assertNotIn("update_id__gt", result)
            self.assertNotIn("search_after", result)
            self.assertEqual(result["type"], "ip")
            self.assertEqual(result["status"], "active")

    def test_fetch_iocs_api_integration_error_retry(self):
        """Test fetch_iocs_from_anomali with APIIntegrationError retry logic."""
        mock_api_integrations = MagicMock()
        mock_logger = MagicMock()

        # First call raises APIIntegrationError, second succeeds
        mock_api_integrations.execute_command_proxy.side_effect = [
            main.APIIntegrationError("Connection error"),
            {
                "status_code": 200,
                "body": {
                    "objects": [{"id": 1, "itype": "ip", "ip": "1.2.3.4"}],
                    "meta": {"total_count": 1, "next": None}
                }
            }
        ]

        with patch('main.time.sleep'):  # Mock sleep to speed up test
            with self.assertRaises(main.APIIntegrationError):
                # Should re-raise APIIntegrationError without retry
                main.fetch_iocs_from_anomali(mock_api_integrations, {}, mock_logger, max_retries=0)

    def test_clear_update_id_for_type_success(self):
        """Test clear_update_id_for_type successful deletion."""
        mock_api_client = MagicMock()
        mock_headers = {"X-CS-APP-ID": "test-app"}
        mock_logger = MagicMock()

        mock_api_client.DeleteObject.return_value = {"status_code": 200}

        main.clear_update_id_for_type(mock_api_client, "ip", mock_logger)

        mock_api_client.DeleteObject.assert_called_once_with(
            collection_name="update_id_tracker",
            object_key="last_update_ip"
        )
        mock_logger.info.assert_any_call("Successfully cleared update_id for type ip")

    def test_clear_update_id_for_type_not_found(self):
        """Test clear_update_id_for_type when update_id doesn't exist."""
        mock_api_client = MagicMock()
        mock_headers = {"X-CS-APP-ID": "test-app"}
        mock_logger = MagicMock()

        mock_api_client.DeleteObject.side_effect = Exception("Object not found")

        # Should not raise exception, just log
        main.clear_update_id_for_type(mock_api_client, "domain", mock_logger)

        mock_logger.info.assert_any_call("No update_id to clear for type domain: Object not found")

    def test_update_job_error_handling(self):
        """Test update_job with PutObject failure."""
        mock_api_client = MagicMock()
        mock_headers = {"X-CS-APP-ID": "test-app"}
        mock_logger = MagicMock()

        job = {"id": "test-job", "state": "completed"}
        mock_api_client.PutObject.return_value = {"status_code": 500}

        with self.assertRaises(main.JobError):
            main.update_job(mock_api_client, job, mock_logger)

    def test_get_last_update_id_reads_per_type_key(self):
        """get_last_update_id reads last_update_<type> and returns the decoded tracker."""
        mock_api_client = MagicMock()
        mock_api_client.GetObject.return_value = b'{"update_id": "123", "total_count": 5}'

        result = main.get_last_update_id(mock_api_client, "ip", MagicMock())

        self.assertEqual(result, {"update_id": "123", "total_count": 5})
        mock_api_client.GetObject.assert_called_once_with(
            collection_name="update_id_tracker", object_key="last_update_ip"
        )

    def test_get_last_update_id_without_type_uses_main_key(self):
        """With no type filter, the main last_update key is read."""
        mock_api_client = MagicMock()
        mock_api_client.GetObject.return_value = b'{"update_id": "7"}'

        result = main.get_last_update_id(mock_api_client, None, MagicMock())

        self.assertEqual(result, {"update_id": "7"})
        self.assertEqual(mock_api_client.GetObject.call_args.kwargs["object_key"], "last_update")

    def test_get_last_update_id_returns_none_when_missing_or_corrupt(self):
        """A missing object or unreadable JSON means start fresh, not crash."""
        for name, side_effect in [("not found", Exception("Object not found")),
                                  ("bad json", [b"not json"])]:
            with self.subTest(name):
                mock_api_client = MagicMock()
                mock_api_client.GetObject.side_effect = side_effect
                self.assertIsNone(main.get_last_update_id(mock_api_client, "ip", MagicMock()))

    def test_clear_collection_data_error_handling(self):
        """Test clear_collection_data error handling."""
        mock_api_client = MagicMock()
        mock_headers = {"X-CS-APP-ID": "test-app"}
        mock_logger = MagicMock()

        # Mock one DeleteObject call to fail
        mock_api_client.DeleteObject.side_effect = [
            Exception("Not found"),  # last_update (expected)
            RuntimeError("Unexpected error"),  # last_update_ip (unexpected)
            {"status_code": 200},  # remaining calls
            {"status_code": 200},
            {"status_code": 200},
            {"status_code": 200},
            {"status_code": 200},
            {"status_code": 200},
            {"status_code": 200},
        ]

        # Should not raise exception, just log errors
        main.clear_collection_data(mock_api_client, mock_logger)

        # Verify the expected number of calls were made
        # 9 keys: last_update + 8 type-specific (ip, domain, url, email, hash, hash_md5, hash_sha1, hash_sha256)
        self.assertEqual(mock_api_client.DeleteObject.call_count, 9)

    def test_process_iocs_existing_file_writes_only_new_rows(self):
        """A file that already exists in NGSIEM gets only the new rows; the server merges them."""
        mock_logger = MagicMock()

        new_iocs = [
            {
                "itype": "ip",
                "ip": "1.2.3.4",
                "confidence": 90,
                "threat_type": "malware",
                "meta": {"severity": "high"},
                "source": "test",
                "tags": [{"name": "botnet"}, {"name": "c2"}],
                "expiration_ts": "2099-01-01"
            }
        ]
        existing_files = {"anomali_threatstream_ip.csv"}

        with tempfile.TemporaryDirectory() as temp_dir:
            csv_files, stats = main.process_iocs_to_csv(
                new_iocs, temp_dir, existing_files, mock_logger, repository="search-all"
            )

            self.assertEqual(csv_files, [os.path.join(temp_dir, "anomali_threatstream_ip.csv")])
            self.assertEqual(stats["files_with_new_data"], 1)
            with open(csv_files[0], newline='', encoding='utf-8') as f:
                rows = list(csv.reader(f))
            self.assertEqual(rows, [
                ["destination.ip", "confidence", "threat_type", "severity", "source", "tags",
                 "expiration_ts"],
                ["1.2.3.4", "90", "malware", "high", "test", "botnet,c2", "2099-01-01"],
            ])

    def test_save_update_id_with_errors(self):
        """Test save_update_id with various error scenarios."""
        mock_api_client = MagicMock()
        mock_headers = {"X-CS-APP-ID": "test-app"}
        mock_logger = MagicMock()

        update_data = {"update_id": "12345"}

        # Test with non-Exception error (should re-raise)
        mock_api_client.PutObject.side_effect = RuntimeError("Unexpected error")

        with self.assertRaises(RuntimeError):
            main.save_update_id(mock_api_client, update_data, "ip", mock_logger)

    def test_build_query_params_with_job_update_id(self):
        """Test build_query_params uses job's stored update_id."""
        mock_api_client = MagicMock()
        mock_headers = {}
        mock_logger = MagicMock()

        # Create a job with stored parameters
        job = {
            "id": "test-job",
            "parameters": {
                "search_after": "job_stored_12345",
                "status": "active"
            }
        }

        # Test that job's cursor is used instead of calling get_last_update_id
        result = main.build_query_params(
            None, "active", None, 1000, mock_api_client, mock_headers, mock_logger, job
        )

        # Should use job's stored cursor
        self.assertEqual(result["search_after"], "job_stored_12345")
        self.assertEqual(result["status"], "active")
        self.assertEqual(result["limit"], 1000)
        self.assertEqual(result["order_by"], "update_id")
        # The job's cursor is used directly, so the tracker collection isn't read.
        mock_api_client.GetObject.assert_not_called()

    def test_build_query_params_job_fallback_to_direct_lookup(self):
        """Test build_query_params with job parameters (preferred approach)."""
        mock_api_client = MagicMock()
        mock_headers = {}
        mock_logger = MagicMock()

        # Create a job with stored parameters
        job = {
            "id": "test-job",
            "parameters": {
                "search_after": "job_stored_67890",
                "status": "active",
                "type": "ip"
            }
        }

        result = main.build_query_params(
            None, None, "ip", 1000, mock_api_client, mock_headers, mock_logger, job
        )

        # Should use job's stored parameters
        self.assertEqual(result["search_after"], "job_stored_67890")
        self.assertEqual(result["type"], "ip")
        self.assertEqual(result["status"], "active")
        self.assertEqual(result["limit"], 1000)
        self.assertEqual(result["order_by"], "update_id")

    def test_build_query_params_with_confidence_filters(self):
        """Test build_query_params with confidence filtering parameters."""
        mock_api_client = MagicMock()
        mock_headers = {}
        mock_logger = MagicMock()

        # Create a job with stored parameters
        job = {
            "id": "test-job",
            "parameters": {
                "search_after": "12345",
                "status": "active",
                "type": "ip"
            }
        }

        # Test with all confidence filters
        result = main.build_query_params(
            None, "active", "ip", 1000, mock_api_client, mock_headers, mock_logger, job,
            confidence_gt=50, confidence_gte=60, confidence_lt=90, confidence_lte=95
        )

        # Should include confidence filtering parameters
        self.assertEqual(result["confidence__gt"], 50)
        self.assertEqual(result["confidence__gte"], 60)
        self.assertEqual(result["confidence__lt"], 90)
        self.assertEqual(result["confidence__lte"], 95)

    def test_build_query_params_with_partial_confidence_filters(self):
        """Test build_query_params with only some confidence filters."""
        mock_api_client = MagicMock()
        mock_headers = {}
        mock_logger = MagicMock()

        job = {
            "id": "test-job",
            "parameters": {
                "search_after": "12345",
                "status": "active"
            }
        }

        # Test with only confidence_gte filter
        result = main.build_query_params(
            None, "active", None, 1000, mock_api_client, mock_headers, mock_logger, job,
            confidence_gte=70
        )

        # Should include only the specified confidence filter
        self.assertEqual(result["confidence__gte"], 70)
        self.assertNotIn("confidence__gt", result)
        self.assertNotIn("confidence__lt", result)
        self.assertNotIn("confidence__lte", result)

    def test_build_query_params_no_confidence_filters(self):
        """Test build_query_params without confidence filters (default behavior)."""
        mock_api_client = MagicMock()
        mock_headers = {}
        mock_logger = MagicMock()

        job = {
            "id": "test-job",
            "parameters": {
                "search_after": "12345",
                "status": "active"
            }
        }

        # Test without any confidence filters
        result = main.build_query_params(
            None, "active", None, 1000, mock_api_client, mock_headers, mock_logger, job
        )

        # Should not include confidence filtering parameters
        self.assertNotIn("confidence__gt", result)
        self.assertNotIn("confidence__gte", result)
        self.assertNotIn("confidence__lt", result)
        self.assertNotIn("confidence__lte", result)

    def test_build_query_params_with_severity_filter(self):
        """Test build_query_params with severity filtering parameter."""
        mock_api_client = MagicMock()
        mock_headers = {}
        mock_logger = MagicMock()

        job = {
            "id": "test-job",
            "parameters": {
                "search_after": "12345",
                "status": "active"
            }
        }

        result = main.build_query_params(
            None, "active", None, 1000, mock_api_client, mock_headers, mock_logger, job,
            severity="high"
        )

        self.assertEqual(result["meta.severity"], "high")

    def test_build_query_params_no_severity_filter(self):
        """Test build_query_params without severity filter (default behavior)."""
        mock_api_client = MagicMock()
        mock_headers = {}
        mock_logger = MagicMock()

        job = {
            "id": "test-job",
            "parameters": {
                "search_after": "12345",
                "status": "active"
            }
        }

        result = main.build_query_params(
            None, "active", None, 1000, mock_api_client, mock_headers, mock_logger, job
        )

        self.assertNotIn("severity", result)

    def test_build_query_params_with_itype_filter(self):
        """Test build_query_params with itype filtering parameter."""
        mock_api_client = MagicMock()
        mock_headers = {}
        mock_logger = MagicMock()

        job = {
            "id": "test-job",
            "parameters": {
                "search_after": "12345",
                "status": "active"
            }
        }

        result = main.build_query_params(
            None, "active", None, 1000, mock_api_client, mock_headers, mock_logger, job,
            itype="bot_ip"
        )

        self.assertEqual(result["itype"], "bot_ip")

    def test_build_query_params_with_tlp_filter(self):
        """Test build_query_params with TLP filtering parameter."""
        mock_api_client = MagicMock()
        mock_headers = {}
        mock_logger = MagicMock()

        job = {
            "id": "test-job",
            "parameters": {
                "search_after": "12345",
                "status": "active"
            }
        }

        result = main.build_query_params(
            None, "active", None, 1000, mock_api_client, mock_headers, mock_logger, job,
            tlp="amber"
        )

        self.assertEqual(result["tlp"], "amber")

    def test_build_query_params_with_value_contains_filter(self):
        """Test build_query_params with value__contains filtering parameter."""
        mock_api_client = MagicMock()
        mock_headers = {}
        mock_logger = MagicMock()

        job = {
            "id": "test-job",
            "parameters": {
                "search_after": "12345",
                "status": "active"
            }
        }

        result = main.build_query_params(
            None, "active", None, 1000, mock_api_client, mock_headers, mock_logger, job,
            value_contains="malware"
        )

        self.assertEqual(result["value__contains"], "malware")

    def test_build_query_params_with_value_startswith_filter(self):
        """Test build_query_params with value__startswith filtering parameter."""
        mock_api_client = MagicMock()
        mock_headers = {}
        mock_logger = MagicMock()

        job = {
            "id": "test-job",
            "parameters": {
                "search_after": "12345",
                "status": "active"
            }
        }

        result = main.build_query_params(
            None, "active", None, 1000, mock_api_client, mock_headers, mock_logger, job,
            value_startswith="192.168"
        )

        self.assertEqual(result["value__startswith"], "192.168")

    def test_build_query_params_with_tags_name_filter(self):
        """Test build_query_params with tags.name filtering parameter."""
        mock_api_client = MagicMock()
        mock_headers = {}
        mock_logger = MagicMock()

        job = {
            "id": "test-job",
            "parameters": {
                "search_after": "12345",
                "status": "active"
            }
        }

        result = main.build_query_params(
            None, "active", None, 1000, mock_api_client, mock_headers, mock_logger, job,
            tags_name="apt"
        )

        self.assertEqual(result["tags.name"], "apt")

    def test_build_query_params_with_search_filter(self):
        """Test build_query_params with search_filter parameter."""
        mock_api_client = MagicMock()
        mock_headers = {}
        mock_logger = MagicMock()

        job = {
            "id": "test-job",
            "parameters": {
                "search_after": "12345",
                "status": "active"
            }
        }

        result = main.build_query_params(
            None, "active", None, 1000, mock_api_client, mock_headers, mock_logger, job,
            search_filter=42
        )

        self.assertEqual(result["search_filter"], 42)

    def test_build_query_params_with_advanced_query(self):
        """Test build_query_params with q (advanced query) parameter."""
        mock_api_client = MagicMock()
        mock_headers = {}
        mock_logger = MagicMock()

        job = {
            "id": "test-job",
            "parameters": {
                "search_after": "12345",
                "status": "active"
            }
        }

        result = main.build_query_params(
            None, "active", None, 1000, mock_api_client, mock_headers, mock_logger, job,
            q="status=active AND confidence>=80"
        )

        self.assertEqual(result["q"], "status=active AND confidence>=80")

    def test_build_query_params_all_new_filters(self):
        """Test build_query_params with all new filter parameters together."""
        mock_api_client = MagicMock()
        mock_headers = {}
        mock_logger = MagicMock()

        job = {
            "id": "test-job",
            "parameters": {
                "search_after": "12345",
                "status": "active"
            }
        }

        result = main.build_query_params(
            None, "active", None, 1000, mock_api_client, mock_headers, mock_logger, job,
            itype="mal_domain", tlp="red", value_contains="evil",
            value_startswith="10.", tags_name="ransomware",
            search_filter=99, q="threat_type=malware"
        )

        self.assertEqual(result["itype"], "mal_domain")
        self.assertEqual(result["tlp"], "red")
        self.assertEqual(result["value__contains"], "evil")
        self.assertEqual(result["value__startswith"], "10.")
        self.assertEqual(result["tags.name"], "ransomware")
        self.assertEqual(result["search_filter"], 99)
        self.assertEqual(result["q"], "threat_type=malware")

    def test_build_query_params_no_new_filters(self):
        """Test build_query_params without new filter parameters (default behavior)."""
        mock_api_client = MagicMock()
        mock_headers = {}
        mock_logger = MagicMock()

        job = {
            "id": "test-job",
            "parameters": {
                "search_after": "12345",
                "status": "active"
            }
        }

        result = main.build_query_params(
            None, "active", None, 1000, mock_api_client, mock_headers, mock_logger, job
        )

        for key in ["itype", "tlp", "value__contains", "value__startswith", "tags.name", "search_filter", "q"]:
            self.assertNotIn(key, result)

    def test_limit_clamped_for_zero(self):
        """Test that limit=0 is clamped to 1000 (matches Go behavior)."""
        mock_logger = MagicMock()
        request = Request()
        request.body = {"type": "ip", "limit": 0}
        try:
            main.on_post(request, _config=None, logger=mock_logger)
        except Exception:  # pylint: disable=broad-exception-caught
            pass  # Will fail later due to unmocked APIs; we only check the log
        logged = [str(c) for c in mock_logger.info.call_args_list]
        self.assertTrue(any("limit=1000" in l for l in logged),
                        f"Expected limit=1000 in log, got: {logged}")

    def test_limit_clamped_for_negative(self):
        """Test that limit=-1 is clamped to 1000."""
        mock_logger = MagicMock()
        request = Request()
        request.body = {"type": "ip", "limit": -1}
        try:
            main.on_post(request, _config=None, logger=mock_logger)
        except Exception:  # pylint: disable=broad-exception-caught
            pass
        logged = [str(c) for c in mock_logger.info.call_args_list]
        self.assertTrue(any("limit=1000" in l for l in logged),
                        f"Expected limit=1000 in log, got: {logged}")

    def test_limit_clamped_for_none(self):
        """Test that limit=None (JSON null) is clamped to 1000 instead of raising TypeError."""
        mock_logger = MagicMock()
        request = Request()
        request.body = {"type": "ip", "limit": None}
        try:
            main.on_post(request, _config=None, logger=mock_logger)
        except TypeError:
            self.fail("limit=None should not raise TypeError")
        except Exception:  # pylint: disable=broad-exception-caught
            pass
        logged = [str(c) for c in mock_logger.info.call_args_list]
        self.assertTrue(any("limit=1000" in l for l in logged),
                        f"Expected limit=1000 in log, got: {logged}")

    def test_limit_clamped_for_string(self):
        """Test that limit='abc' is clamped to 1000 instead of raising TypeError."""
        mock_logger = MagicMock()
        request = Request()
        request.body = {"type": "ip", "limit": "abc"}
        try:
            main.on_post(request, _config=None, logger=mock_logger)
        except TypeError:
            self.fail("limit='abc' should not raise TypeError")
        except Exception:  # pylint: disable=broad-exception-caught
            pass
        logged = [str(c) for c in mock_logger.info.call_args_list]
        self.assertTrue(any("limit=1000" in l for l in logged),
                        f"Expected limit=1000 in log, got: {logged}")

    def test_limit_valid_value_preserved(self):
        """Test that a valid limit (e.g. 500) is preserved as-is."""
        mock_logger = MagicMock()
        request = Request()
        request.body = {"type": "ip", "limit": 500}
        try:
            main.on_post(request, _config=None, logger=mock_logger)
        except Exception:  # pylint: disable=broad-exception-caught
            pass
        logged = [str(c) for c in mock_logger.info.call_args_list]
        self.assertTrue(any("limit=500" in l for l in logged),
                        f"Expected limit=500 in log, got: {logged}")

    def test_fetch_iocs_multi_status_rate_limit(self):
        """Test fetch_iocs_from_anomali with 207 multi-status containing 429 rate limit."""
        mock_api_integrations = MagicMock()
        mock_logger = MagicMock()

        # Mock 207 response with embedded 429 error
        mock_api_integrations.execute_command_proxy.side_effect = [
            {
                "status_code": 207,
                "body": {
                    "errors": [{"code": 429, "message": "Rate limit in multi-status"}]
                }
            },
            {
                "status_code": 200,
                "body": {
                    "objects": [{"id": 1, "itype": "ip", "ip": "1.2.3.4"}],
                    "meta": {"total_count": 1, "next": None}
                }
            }
        ]

        with patch('main.time.sleep'):
            iocs, meta = main.fetch_iocs_from_anomali(mock_api_integrations, {}, mock_logger, max_retries=1)

            self.assertEqual(len(iocs), 1)
            self.assertEqual(mock_api_integrations.execute_command_proxy.call_count, 2)

    @staticmethod
    def _ok_response():
        return {
            "status_code": 200,
            "body": {
                "objects": [{"id": 1, "itype": "ip", "ip": "1.2.3.4"}],
                "meta": {"total_count": 1, "next": None}
            }
        }

    def test_fetch_iocs_server_error_retries_then_succeeds(self):
        """A transient 5xx is retried after an exponential backoff, and the warning names the error."""
        for status in (500, 502, 503, 504):
            with self.subTest(status=status):
                mock_api_integrations = MagicMock()
                mock_logger = MagicMock()
                mock_api_integrations.execute_command_proxy.side_effect = [
                    {"status_code": status, "body": {"errors": "upstream hiccup"}},
                    self._ok_response(),
                ]

                with patch('main.time.sleep') as mock_sleep:
                    iocs, _ = main.fetch_iocs_from_anomali(mock_api_integrations, {}, mock_logger)

                self.assertEqual([ioc["ip"] for ioc in iocs], ["1.2.3.4"])
                self.assertEqual(mock_api_integrations.execute_command_proxy.call_count, 2)
                # First backoff is 5s plus up to 2s of jitter; the generic error path sleeps 1s.
                mock_sleep.assert_called_once()
                self.assertGreaterEqual(mock_sleep.call_args[0][0], 5)
                self.assertLessEqual(mock_sleep.call_args[0][0], 7)
                warning = mock_logger.warning.call_args[0][0]
                self.assertIn(f"Server error (HTTP {status}): upstream hiccup", warning)
                self.assertIn("retry 1/2", warning)

    def test_fetch_iocs_server_error_gives_up_after_two_retries(self):
        """Server errors stop after MAX_SERVER_ERROR_RETRIES even when max_retries is higher,
        and the raised error keeps the upstream message."""
        mock_api_integrations = MagicMock()
        mock_logger = MagicMock()
        mock_api_integrations.execute_command_proxy.return_value = {
            "status_code": 503, "body": {"errors": "Service Unavailable"}
        }

        with patch('main.time.sleep') as mock_sleep:
            with self.assertRaises(main.APIIntegrationError) as ctx:
                main.fetch_iocs_from_anomali(mock_api_integrations, {}, mock_logger, max_retries=5)

        self.assertEqual(
            str(ctx.exception), "Server error (HTTP 503) after 2 retries: Service Unavailable"
        )
        self.assertEqual(mock_api_integrations.execute_command_proxy.call_count, 3)
        self.assertEqual(mock_sleep.call_count, 2)

    def test_fetch_iocs_server_error_respects_lower_max_retries(self):
        """A caller's max_retries below the server-error cap still wins."""
        mock_api_integrations = MagicMock()
        mock_api_integrations.execute_command_proxy.return_value = {
            "status_code": 500, "body": {"errors": "Internal Server Error"}
        }

        with patch('main.time.sleep'):
            with self.assertRaises(main.APIIntegrationError) as ctx:
                main.fetch_iocs_from_anomali(mock_api_integrations, {}, MagicMock(), max_retries=1)

        self.assertIn("after 1 retries", str(ctx.exception))
        self.assertEqual(mock_api_integrations.execute_command_proxy.call_count, 2)

    def test_fetch_iocs_server_error_honors_retry_after_header(self):
        """A 503 with an integer Retry-After header waits that long instead of the backoff."""
        mock_api_integrations = MagicMock()
        mock_api_integrations.execute_command_proxy.side_effect = [
            {"status_code": 503, "headers": {"Retry-After": "3"}, "body": {"errors": "busy"}},
            self._ok_response(),
        ]

        with patch('main.time.sleep') as mock_sleep:
            iocs, _ = main.fetch_iocs_from_anomali(mock_api_integrations, {}, MagicMock())

        self.assertEqual(len(iocs), 1)
        mock_sleep.assert_called_once_with(3)

    def test_fetch_iocs_does_not_retry_client_errors(self):
        """A 4xx other than 429 fails on the first call with the upstream message."""
        mock_api_integrations = MagicMock()
        mock_api_integrations.execute_command_proxy.return_value = {
            "status_code": 401, "body": {"errors": "Invalid API key"}
        }

        with patch('main.time.sleep') as mock_sleep:
            with self.assertRaises(main.APIIntegrationError) as ctx:
                main.fetch_iocs_from_anomali(mock_api_integrations, {}, MagicMock())

        self.assertEqual(str(ctx.exception), "API call failed with status 401: Invalid API key")
        self.assertEqual(mock_api_integrations.execute_command_proxy.call_count, 1)
        mock_sleep.assert_not_called()

    def test_fetch_iocs_retries_server_error_embedded_in_207(self):
        """A 207 that carries only an embedded 5xx and no data is retried, not treated as an empty page."""
        mock_api_integrations = MagicMock()
        mock_logger = MagicMock()
        mock_api_integrations.execute_command_proxy.side_effect = [
            {"status_code": 207, "body": {"errors": [{"code": 502, "message": "Bad Gateway"}]}},
            self._ok_response(),
        ]

        with patch('main.time.sleep') as mock_sleep:
            iocs, _ = main.fetch_iocs_from_anomali(mock_api_integrations, {}, mock_logger)

        self.assertEqual(len(iocs), 1)
        self.assertEqual(mock_api_integrations.execute_command_proxy.call_count, 2)
        mock_sleep.assert_called_once()
        self.assertIn("Server error (HTTP 502): Bad Gateway", mock_logger.warning.call_args[0][0])

    def test_fetch_iocs_keeps_data_from_207_with_embedded_server_error(self):
        """A 207 that has objects alongside an embedded 5xx returns those objects without retrying."""
        mock_api_integrations = MagicMock()
        mock_api_integrations.execute_command_proxy.return_value = {
            "status_code": 207,
            "body": {
                "errors": [{"code": 500, "message": "one shard failed"}],
                "objects": [{"id": 7, "itype": "domain", "value": "bad.example"}],
                "meta": {"next": None},
            }
        }

        with patch('main.time.sleep') as mock_sleep:
            iocs, _ = main.fetch_iocs_from_anomali(mock_api_integrations, {}, MagicMock())

        self.assertEqual([ioc["id"] for ioc in iocs], [7])
        self.assertEqual(mock_api_integrations.execute_command_proxy.call_count, 1)
        mock_sleep.assert_not_called()

    def test_fetch_iocs_server_error_stops_when_backoff_would_pass_deadline(self):
        """When the next backoff wouldn't finish before the deadline, it fails now instead of sleeping."""
        mock_api_integrations = MagicMock()
        mock_api_integrations.execute_command_proxy.return_value = {
            "status_code": 500, "body": {"errors": "Internal Server Error"}
        }

        with patch('main.time.sleep') as mock_sleep:
            with self.assertRaises(main.APIIntegrationError) as ctx:
                # The first backoff is at least 5s, so a deadline 2s away leaves no room to retry.
                main.fetch_iocs_from_anomali(
                    mock_api_integrations, {}, MagicMock(), deadline=main.time.time() + 2
                )

        self.assertEqual(
            str(ctx.exception),
            "Server error (HTTP 500): Internal Server Error; "
            "not enough time left to retry before the function deadline"
        )
        self.assertEqual(mock_api_integrations.execute_command_proxy.call_count, 1)
        mock_sleep.assert_not_called()

    def test_fetch_iocs_server_error_retries_when_deadline_leaves_room(self):
        """A deadline far enough out still allows the retry."""
        mock_api_integrations = MagicMock()
        mock_api_integrations.execute_command_proxy.side_effect = [
            {"status_code": 500, "body": {"errors": "Internal Server Error"}},
            self._ok_response(),
        ]

        with patch('main.time.sleep') as mock_sleep:
            iocs, _ = main.fetch_iocs_from_anomali(
                mock_api_integrations, {}, MagicMock(), deadline=main.time.time() + 600
            )

        self.assertEqual(len(iocs), 1)
        mock_sleep.assert_called_once()

    def test_fetch_iocs_rate_limit_stops_when_backoff_would_pass_deadline(self):
        """The 429 branch applies the same deadline check as server errors."""
        mock_api_integrations = MagicMock()
        mock_api_integrations.execute_command_proxy.return_value = {
            "status_code": 429, "headers": {"Retry-After": "30"}, "body": {"errors": "slow down"}
        }

        with patch('main.time.sleep') as mock_sleep:
            with self.assertRaises(main.APIIntegrationError) as ctx:
                main.fetch_iocs_from_anomali(
                    mock_api_integrations, {}, MagicMock(), deadline=main.time.time() + 10
                )

        self.assertIn("Rate limited (slow down); not enough time left", str(ctx.exception))
        mock_sleep.assert_not_called()

    def test_is_retryable_response_status_codes(self):
        """_call_with_retry treats 429 and transient 5xx codes as retryable, and nothing else."""
        cases = {200: False, 207: False, 400: False, 401: False, 404: False,
                 429: True, 500: True, 502: True, 503: True, 504: True, 501: False}
        is_retryable = main._is_retryable_response  # pylint: disable=protected-access
        for status, expected in cases.items():
            with self.subTest(status=status):
                self.assertIs(is_retryable({"status_code": status}), expected)
        self.assertFalse(is_retryable("not a dict"))

    def test_fetch_iocs_non_api_error_retry(self):
        """Test fetch_iocs_from_anomali with non-API error that gets retried."""
        mock_api_integrations = MagicMock()
        mock_logger = MagicMock()

        # First call raises general exception, second succeeds
        mock_api_integrations.execute_command_proxy.side_effect = [
            RuntimeError("Connection timeout"),
            {
                "status_code": 200,
                "body": {
                    "objects": [{"id": 1, "itype": "ip", "ip": "1.2.3.4"}],
                    "meta": {"total_count": 1, "next": None}
                }
            }
        ]

        with patch('main.time.sleep'):
            iocs, meta = main.fetch_iocs_from_anomali(mock_api_integrations, {}, mock_logger, max_retries=1)

            self.assertEqual(len(iocs), 1)
            self.assertEqual(mock_api_integrations.execute_command_proxy.call_count, 2)

    def test_extract_next_token_malformed_url(self):
        """Test extract_next_token_from_meta with malformed URL that causes parsing error."""
        mock_logger = MagicMock()

        # Create a mock that will cause urlparse to raise an exception
        meta = {"next": "not-a-valid-url://malformed"}
        iocs = [{"update_id": "fallback_123"}]

        with patch('main.urlparse', side_effect=ValueError("Invalid URL")):
            result = main.extract_next_token_from_meta(meta, iocs, mock_logger)

            # Should fallback to last IOC's update_id
            self.assertEqual(result, "fallback_123")
            mock_logger.warning.assert_called_with(
                "Could not parse next URL not-a-valid-url://malformed: Invalid URL, using fallback"
            )

    def test_upload_csv_files_exception_handling(self):
        """Test upload_csv_files_to_ngsiem with exception during upload."""
        mock_logger = MagicMock()

        with patch('main.NGSIEM') as mock_ngsiem_class:
            mock_ngsiem = MagicMock()
            mock_ngsiem_class.return_value = mock_ngsiem

            # Mock upload_file to raise exception
            mock_ngsiem.upload_file.side_effect = RuntimeError("Network error")

            with tempfile.NamedTemporaryFile(suffix='.csv', delete=False) as temp_file:
                temp_file.write(b"test,data\n1,2")
                temp_file.flush()

                try:
                    results = main.upload_csv_files_to_ngsiem([temp_file.name], "search-all", mock_logger)

                    self.assertEqual(len(results), 1)
                    self.assertEqual(results[0]["status"], "error")
                    self.assertIn("Network error", results[0]["message"])
                finally:
                    os.unlink(temp_file.name)

    @patch.dict(os.environ, {'TEST_MODE': 'true'})
    def test_create_job_test_mode(self):
        """Test create_job in test mode (lines 231-254)."""
        mock_custom_storage = MagicMock()
        mock_logger = MagicMock()
        headers = {"X-CS-APP-ID": "test-app"}

        with patch('uuid.uuid4') as mock_uuid:
            # Create a mock UUID object that supports str() and slicing
            mock_uuid_obj = MagicMock()
            mock_uuid_obj.__str__ = MagicMock(return_value="test-uuid-12345678")
            mock_uuid.return_value = mock_uuid_obj

            # Test with no IOC type
            result = main.create_job(mock_custom_storage, None, None, mock_logger)

            # Verify mock job structure for test mode
            self.assertTrue(result["id"].startswith("test_"))
            self.assertEqual(result["state"], "running")
            self.assertEqual(result["ioc_type"], "all")
            self.assertEqual(result["parameters"]["status"], "active")
            self.assertNotIn("update_id__gt", result["parameters"])
            self.assertNotIn("search_after", result["parameters"])
            self.assertNotIn("type", result["parameters"])  # No type filter for all types

            # Test with specific IOC type
            result_typed = main.create_job(mock_custom_storage, None, "ip", mock_logger)

            # Verify type-specific mock job
            self.assertTrue(result_typed["id"].endswith("_ip"))
            self.assertEqual(result_typed["ioc_type"], "ip")
            self.assertEqual(result_typed["parameters"]["type"], "ip")

            # Verify no actual API calls were made in test mode
            mock_custom_storage.PutObject.assert_not_called()

            # Verify test mode log message
            mock_logger.info.assert_any_call(f"TEST MODE: Created mock job: {result}")

    @patch.dict(os.environ, {'TEST_MODE': 'true'})
    def test_update_job_test_mode(self):
        """Test update_job in test mode (lines 318-319)."""
        mock_custom_storage = MagicMock()
        mock_logger = MagicMock()
        headers = {"X-CS-APP-ID": "test-app"}

        job = {"id": "test-job-123", "state": "completed"}

        main.update_job(mock_custom_storage, job, mock_logger)

        # Verify no actual API calls were made in test mode
        mock_custom_storage.PutObject.assert_not_called()

        # Verify test mode log message
        mock_logger.info.assert_called_with("TEST MODE: Mock job update for test-job-123 with state: completed")

    @patch.dict(os.environ, {'TEST_MODE': 'true'})
    def test_upload_csv_files_locally(self):
        """Test upload_csv_files_locally functionality (lines 960-998)."""
        mock_logger = MagicMock()

        with tempfile.TemporaryDirectory() as temp_dir:
            # Create a test CSV file
            test_csv_path = os.path.join(temp_dir, "test_file.csv")
            test_csv_content = (
                "destination.ip,confidence,threat_type,severity,source,tags,expiration_ts\n"
                "1.2.3.4,90,malware,high,test,tag1,2024-12-31T23:59:59Z\n"
            )

            with open(test_csv_path, 'w', encoding='utf-8') as f:
                f.write(test_csv_content)

            # Mock os.getcwd to return our temp directory
            with patch('os.getcwd', return_value=temp_dir):
                # Test uploading the file locally
                results = main.upload_csv_files_locally([test_csv_path], "search-all", mock_logger)

                # Should return success result
                self.assertEqual(len(results), 1)
                self.assertEqual(results[0]["status"], "success")
                self.assertEqual(results[0]["file"], "test_file.csv")
                self.assertIn("local_path", results[0])
                self.assertIn("size_bytes", results[0])

                # Verify file was copied to test output directory
                expected_path = os.path.join(temp_dir, "test_output", "search-all", "test_file.csv")
                self.assertTrue(os.path.exists(expected_path))

                # Verify file content is preserved
                with open(expected_path, 'r', encoding='utf-8') as f:
                    copied_content = f.read()
                self.assertEqual(copied_content, test_csv_content)

                # Test error handling with invalid file
                invalid_file_path = os.path.join(temp_dir, "nonexistent.csv")
                error_results = main.upload_csv_files_locally([invalid_file_path], "search-all", mock_logger)

                # Should return error result
                self.assertEqual(len(error_results), 1)
                self.assertEqual(error_results[0]["status"], "error")
                self.assertIn("Local write failed", error_results[0]["message"])

    def test_on_post_job_creation_failure(self):
        """Test on_post when job creation fails."""
        mock_logger = MagicMock()

        with patch('main.APIIntegrations'), \
             patch('main.CustomStorage') as mock_custom_storage_class, \
             patch('main.NGSIEM') as mock_ngsiem_class:

            mock_custom_storage = MagicMock()
            mock_custom_storage_class.return_value = mock_custom_storage
            mock_ngsiem = MagicMock()
            mock_ngsiem_class.return_value = mock_ngsiem

            # Mock that no existing files are found (return 404 dict)
            mock_ngsiem.get_file.return_value = {"status_code": 404}

            # Mock clear_collection_data calls - all fail (not found)
            # 9 keys: last_update + 8 type-specific
            mock_custom_storage.DeleteObject.side_effect = [Exception("Not found")] * 9
            # Mock get_last_update_id - GetObject raises exception
            mock_custom_storage.GetObject.side_effect = [
                Exception("Object not found"),  # get_last_update_id
            ]
            # Mock create_job - PutObject fails
            mock_custom_storage.PutObject.side_effect = [
                {"status_code": 500}  # create_job PutObject fails
            ]

            request = Request()
            request.body = {}

            response = main.on_post(request, _config=None, logger=mock_logger)

            self.assertEqual(response.code, 500)
            self.assertEqual(len(response.errors), 1)
            self.assertIn("Internal error", response.errors[0].message)



    @patch('main.NGSIEM')
    def test_check_existing_file_metadata(self, mock_ngsiem_class):
        """Test check_existing_file_metadata returns correct filename->exists mapping."""
        mock_ngsiem = MagicMock()
        mock_ngsiem_class.return_value = mock_ngsiem
        mock_logger = MagicMock()

        # Mock list_lookup_files response: ip file exists
        mock_ngsiem.list_lookup_files.return_value = {
            "status_code": 200,
            "body": {
                "resources": ["anomali_threatstream_ip.csv"]
            }
        }

        result = main.check_existing_file_metadata("search-all", "ip", mock_logger)

        self.assertEqual(result, {"anomali_threatstream_ip.csv"})
        self.assertEqual(mock_ngsiem.list_lookup_files.call_count, 1)

    @patch('main.NGSIEM')
    def test_check_existing_file_metadata_hash_type(self, mock_ngsiem_class):
        """Test check_existing_file_metadata with hash type (checks all 3 hash files)."""
        mock_ngsiem = MagicMock()
        mock_ngsiem_class.return_value = mock_ngsiem
        mock_logger = MagicMock()

        # Mock list_lookup_files responses for each hash file
        mock_ngsiem.list_lookup_files.side_effect = [
            {
                "status_code": 200,
                "body": {
                    "resources": ["anomali_threatstream_hash_md5.csv"]
                }
            },
            {
                "status_code": 200,
                "body": {
                    "resources": ["anomali_threatstream_hash_sha1.csv"]
                }
            },
            {
                "status_code": 200,
                "body": {
                    "resources": []  # sha256 not found
                }
            }
        ]

        result = main.check_existing_file_metadata("search-all", "hash", mock_logger)

        self.assertEqual(result, {
            "anomali_threatstream_hash_md5.csv",
            "anomali_threatstream_hash_sha1.csv"
        })

    @patch('main.NGSIEM')
    def test_stream_merge_removed_uses_server_side_update(self, mock_ngsiem_class):
        """Test that when existing_files contains a filename, only new rows are written to CSV.

        Server-side deduplication via update_lookup_file_entries() replaces the old
        stream-merge approach. The CSV file should contain only new rows (not existing).
        """
        mock_ngsiem = MagicMock()
        mock_ngsiem_class.return_value = mock_ngsiem
        mock_logger = MagicMock()

        new_iocs = [
            {
                "itype": "ip",
                "ip": "5.6.7.8",
                "confidence": 85,
                "threat_type": "botnet",
                "meta": {"severity": "medium"},
                "source": "test2",
                "tags": [],
                "expiration_ts": ""
            }
        ]

        # existing_files with filename in set triggers server-side update path
        existing_files = {
            "anomali_threatstream_ip.csv"
        }

        with tempfile.TemporaryDirectory() as temp_dir:
            csv_files, stats = main.process_iocs_to_csv(
                new_iocs, temp_dir, existing_files, mock_logger, repository="search-all"
            )

            self.assertEqual(len(csv_files), 1)

            with open(csv_files[0], 'r', encoding='utf-8') as f:
                reader = csv.DictReader(f)
                rows = list(reader)

            # Only new rows written (server-side dedup handles existing rows)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["destination.ip"], "5.6.7.8")

        # NGSIEM.get_file should NOT be called (no stream-merge)
        mock_ngsiem.get_file.assert_not_called()

    @patch('main.NGSIEM')
    def test_upload_entries_to_ngsiem_existing_file(self, mock_ngsiem_class):
        """Test upload_entries_to_ngsiem uses update mode for existing files."""
        mock_ngsiem = MagicMock()
        mock_ngsiem_class.return_value = mock_ngsiem
        mock_logger = MagicMock()

        mock_ngsiem.update_lookup_file_entries.return_value = {
            "status_code": 200,
            "body": {"message": "success"}
        }

        existing_files = {
            "anomali_threatstream_ip.csv"
        }

        with tempfile.TemporaryDirectory() as temp_dir:
            # Write a test CSV file
            csv_path = os.path.join(temp_dir, "anomali_threatstream_ip.csv")
            with open(csv_path, 'w', newline='', encoding='utf-8') as f:
                writer = csv.writer(f, quoting=csv.QUOTE_ALL)
                writer.writerow(["destination.ip", "confidence", "threat_type", "severity", "source", "tags", "expiration_ts"])
                writer.writerow(["1.2.3.4", "90", "malware", "high", "feed1", "tag1", "2026-01-01"])

            results = main.upload_entries_to_ngsiem(
                [csv_path], "search-all", existing_files, mock_logger
            )

            self.assertEqual(len(results), 1)
            self.assertEqual(results[0]["status"], "success")

            # Verify update_lookup_file_entries was called with correct params
            mock_ngsiem.update_lookup_file_entries.assert_called_once()
            call_kwargs = mock_ngsiem.update_lookup_file_entries.call_args[1]
            self.assertEqual(call_kwargs["update_mode"], "update")
            self.assertEqual(call_kwargs["key_columns"], "destination.ip")
            self.assertEqual(call_kwargs["ignore_case"], "false")
            self.assertEqual(call_kwargs["filename"], "anomali_threatstream_ip.csv")

    @patch('main.NGSIEM')
    def test_upload_entries_to_ngsiem_new_file(self, mock_ngsiem_class):
        """Test upload_entries_to_ngsiem uses append mode for new files."""
        mock_ngsiem = MagicMock()
        mock_ngsiem_class.return_value = mock_ngsiem
        mock_logger = MagicMock()

        mock_ngsiem.update_lookup_file_entries.return_value = {
            "status_code": 200,
            "body": {"message": "success"}
        }

        # File not in existing_files set → it's a new file
        existing_files = set()

        with tempfile.TemporaryDirectory() as temp_dir:
            csv_path = os.path.join(temp_dir, "anomali_threatstream_domain.csv")
            with open(csv_path, 'w', newline='', encoding='utf-8') as f:
                writer = csv.writer(f, quoting=csv.QUOTE_ALL)
                columns = ["dns.domain.name", "confidence", "threat_type", "severity", "source", "tags", "expiration_ts"]
                writer.writerow(columns)
                writer.writerow(["evil.com", "95", "c2", "critical", "feed1", "", "2026-01-01"])

            results = main.upload_entries_to_ngsiem(
                [csv_path], "search-all", existing_files, mock_logger
            )

            self.assertEqual(len(results), 1)
            self.assertEqual(results[0]["status"], "success")

            # Verify append mode was used
            call_kwargs = mock_ngsiem.update_lookup_file_entries.call_args[1]
            self.assertEqual(call_kwargs["update_mode"], "append")
            # key_columns and ignore_case should NOT be passed for append mode
            self.assertNotIn("key_columns", call_kwargs)
            self.assertNotIn("ignore_case", call_kwargs)

    @patch('main.time.sleep')
    @patch('main.NGSIEM')
    def test_upload_entries_to_ngsiem_error_handling(self, mock_ngsiem_class, mock_sleep):  # pylint: disable=unused-argument
        """Test upload_entries_to_ngsiem raises on API errors after retries exhausted."""
        mock_ngsiem = MagicMock()
        mock_ngsiem_class.return_value = mock_ngsiem
        mock_logger = MagicMock()

        mock_ngsiem.update_lookup_file_entries.return_value = {
            "status_code": 500,
            "body": {"errors": [{"message": "Internal server error"}]}
        }

        existing_files = {
            "anomali_threatstream_ip.csv"
        }

        with tempfile.TemporaryDirectory() as temp_dir:
            csv_path = os.path.join(temp_dir, "anomali_threatstream_ip.csv")
            with open(csv_path, 'w', newline='', encoding='utf-8') as f:
                writer = csv.writer(f, quoting=csv.QUOTE_ALL)
                writer.writerow(["destination.ip", "confidence", "threat_type", "severity", "source", "tags", "expiration_ts"])
                writer.writerow(["1.2.3.4", "90", "malware", "high", "feed1", "", ""])

            with self.assertRaises(main.AnomaliFunctionError) as ctx:
                main.upload_entries_to_ngsiem(
                    [csv_path], "search-all", existing_files, mock_logger
                )

            self.assertIn("HTTP 500", str(ctx.exception))
            self.assertIn("after 5 retries", str(ctx.exception))

    @patch('main.time.sleep')
    @patch('main.NGSIEM')
    def test_upload_entries_to_ngsiem_429_retry_then_success(self, mock_ngsiem_class, mock_sleep):
        """Test upload_entries_to_ngsiem retries on 429 with backoff then succeeds."""
        mock_ngsiem = MagicMock()
        mock_ngsiem_class.return_value = mock_ngsiem
        mock_logger = MagicMock()

        # First two calls return 429, third succeeds
        mock_ngsiem.update_lookup_file_entries.side_effect = [
            {"status_code": 429, "body": {"errors": [{"message": "rate limited"}]}},
            {"status_code": 429, "body": {"errors": [{"message": "rate limited"}]}},
            {"status_code": 200, "body": {"message": "success"}},
        ]

        existing_files = {"anomali_threatstream_ip.csv"}

        with tempfile.TemporaryDirectory() as temp_dir:
            csv_path = os.path.join(temp_dir, "anomali_threatstream_ip.csv")
            with open(csv_path, 'w', newline='', encoding='utf-8') as f:
                writer = csv.writer(f, quoting=csv.QUOTE_ALL)
                writer.writerow(["destination.ip", "confidence", "threat_type", "severity", "source", "tags", "expiration_ts"])
                writer.writerow(["1.2.3.4", "90", "malware", "high", "feed1", "", ""])

            results = main.upload_entries_to_ngsiem(
                [csv_path], "search-all", existing_files, mock_logger
            )

            self.assertEqual(len(results), 1)
            self.assertEqual(results[0]["status"], "success")
            # Called 3 times total (2 retries + 1 success)
            self.assertEqual(mock_ngsiem.update_lookup_file_entries.call_count, 3)
            # Slept twice (backoff between retries)
            self.assertEqual(mock_sleep.call_count, 2)

    @patch('main.time.sleep')
    @patch('main.NGSIEM')
    def test_upload_entries_to_ngsiem_429_exhausted(self, mock_ngsiem_class, mock_sleep):  # pylint: disable=unused-argument
        """Test upload_entries_to_ngsiem raises after exhausting 429 retries."""
        mock_ngsiem = MagicMock()
        mock_ngsiem_class.return_value = mock_ngsiem
        mock_logger = MagicMock()

        # All calls return 429
        mock_ngsiem.update_lookup_file_entries.return_value = {
            "status_code": 429,
            "body": {"errors": [{"message": "rate limited"}]}
        }

        existing_files = {"anomali_threatstream_ip.csv"}

        with tempfile.TemporaryDirectory() as temp_dir:
            csv_path = os.path.join(temp_dir, "anomali_threatstream_ip.csv")
            with open(csv_path, 'w', newline='', encoding='utf-8') as f:
                writer = csv.writer(f, quoting=csv.QUOTE_ALL)
                writer.writerow(["destination.ip", "confidence", "threat_type", "severity", "source", "tags", "expiration_ts"])
                writer.writerow(["1.2.3.4", "90", "malware", "high", "feed1", "", ""])

            with self.assertRaises(main.AnomaliFunctionError) as ctx:
                main.upload_entries_to_ngsiem(
                    [csv_path], "search-all", existing_files, mock_logger
                )

            self.assertIn("429", str(ctx.exception))
            self.assertIn("after 5 retries", str(ctx.exception))

    # ===== Tests for fetch_iocs_multi_page =====

    @patch("main.fetch_iocs_from_anomali")
    @patch("main.extract_next_token_from_meta")
    def test_fetch_iocs_multi_page_single_page_no_next(self, mock_extract, mock_fetch):
        """Test multi-page fetch stops after one page when no next token."""
        mock_logger = MagicMock()
        mock_fetch.return_value = (
            [{"id": 1, "itype": "ip", "ip": "1.2.3.4"}],
            {"total_count": 1}
        )
        mock_extract.return_value = None  # No next token

        iocs, meta, fetch_error = main.fetch_iocs_multi_page(
            MagicMock(), {"limit": 1000}, 100 * 1024 * 1024, 300, mock_logger
        )

        self.assertEqual(len(iocs), 1)
        self.assertEqual(iocs[0]["ip"], "1.2.3.4")
        self.assertEqual(meta["total_count"], 1)
        self.assertIsNone(fetch_error)
        mock_fetch.assert_called_once()

    @patch("main.fetch_iocs_from_anomali")
    @patch("main.extract_next_token_from_meta")
    def test_fetch_iocs_multi_page_multiple_pages(self, mock_extract, mock_fetch):
        """Test multi-page fetch accumulates IOCs across multiple pages."""
        mock_logger = MagicMock()

        page1_iocs = [{"id": 1, "itype": "ip", "ip": "1.1.1.1"}]
        page2_iocs = [{"id": 2, "itype": "ip", "ip": "2.2.2.2"}]
        page3_iocs = [{"id": 3, "itype": "ip", "ip": "3.3.3.3"}]

        mock_fetch.side_effect = [
            (page1_iocs, {"next": "http://example.com?search_after=100"}),
            (page2_iocs, {"next": "http://example.com?search_after=200"}),
            (page3_iocs, {}),  # Last page, no next
        ]
        mock_extract.side_effect = ["100", "200", None]

        iocs, meta, fetch_error = main.fetch_iocs_multi_page(
            MagicMock(), {"limit": 1000}, 100 * 1024 * 1024, 300, mock_logger
        )

        self.assertEqual(len(iocs), 3)
        self.assertEqual(iocs[0]["ip"], "1.1.1.1")
        self.assertEqual(iocs[1]["ip"], "2.2.2.2")
        self.assertEqual(iocs[2]["ip"], "3.3.3.3")
        self.assertEqual(mock_fetch.call_count, 3)

    @patch("main.fetch_iocs_from_anomali")
    @patch("main.extract_next_token_from_meta")
    def test_fetch_iocs_multi_page_stops_on_size_limit(self, mock_extract, mock_fetch):
        """Test multi-page fetch stops when estimated size exceeds max_batch_bytes."""
        mock_logger = MagicMock()

        # Each page returns 1000 IOCs with realistic field data so that
        # _estimate_csv_bytes produces a meaningful size.  The measured
        # per-IOC size (~100 bytes) is used to set a threshold that
        # triggers after exactly 2 pages.
        big_page = [
            {
                "id": i, "itype": "mal_ip", "ip": f"10.0.{i // 256}.{i % 256}",
                "confidence": 85, "threat_type": "c2", "source": "Anomali",
                "meta": {"severity": "high"},
                "tags": [{"name": "apt"}, {"name": "malware"}],
                "expiration_ts": "2026-12-31T00:00:00",
            }
            for i in range(1000)
        ]

        # Measure the actual estimated size of one page after slimming
        slimmed_page = [main._slim_ioc(ioc) for ioc in big_page]  # pylint: disable=protected-access
        one_page_bytes = main._estimate_csv_bytes(slimmed_page)  # pylint: disable=protected-access

        mock_fetch.side_effect = [
            (big_page, {"next": "http://example.com?search_after=100"}),
            (big_page, {"next": "http://example.com?search_after=200"}),
            (big_page, {}),  # Should not be reached
        ]
        mock_extract.side_effect = ["100", "200", None]

        # Set limit between 1 and 2 pages so that page 2 triggers the stop
        max_batch_bytes = one_page_bytes + (one_page_bytes // 2)

        iocs, meta, fetch_error = main.fetch_iocs_multi_page(
            MagicMock(), {"limit": 1000}, max_batch_bytes, 300, mock_logger
        )

        self.assertEqual(len(iocs), 2000)  # Two pages accumulated
        self.assertEqual(mock_fetch.call_count, 2)  # Stopped after 2nd page

    @patch("main.fetch_iocs_from_anomali")
    @patch("main.extract_next_token_from_meta")
    def test_fetch_iocs_multi_page_stops_on_time_limit(self, mock_extract, mock_fetch):
        """Test multi-page fetch stops when elapsed time exceeds max_fetch_time."""
        mock_logger = MagicMock()

        page_iocs = [{"id": 1, "itype": "ip", "ip": "1.1.1.1"}]

        mock_fetch.return_value = (page_iocs, {"next": "http://example.com?search_after=100"})
        mock_extract.return_value = "100"

        # Use max_fetch_time=0 to immediately trigger the time limit after page 1
        iocs, meta, fetch_error = main.fetch_iocs_multi_page(
            MagicMock(), {"limit": 1000}, 100 * 1024 * 1024, 0, mock_logger
        )

        self.assertEqual(len(iocs), 1)  # Only one page fetched
        mock_fetch.assert_called_once()

    @patch("main.fetch_iocs_from_anomali")
    @patch("main.extract_next_token_from_meta")
    def test_fetch_iocs_multi_page_stops_on_zero_iocs(self, mock_extract, mock_fetch):
        """Test multi-page fetch stops when a page returns zero IOCs (no next token)."""
        mock_logger = MagicMock()

        mock_fetch.side_effect = [
            ([{"id": 1, "itype": "ip", "ip": "1.1.1.1"}], {"next": "http://example.com?search_after=100"}),
            ([], {}),  # Empty page
        ]
        mock_extract.side_effect = ["100", None]

        iocs, meta, fetch_error = main.fetch_iocs_multi_page(
            MagicMock(), {"limit": 1000}, 100 * 1024 * 1024, 300, mock_logger
        )

        self.assertEqual(len(iocs), 1)  # Only first page's IOCs
        self.assertEqual(mock_fetch.call_count, 2)

    @patch("main.fetch_iocs_from_anomali")
    def test_fetch_iocs_multi_page_error_first_page_raises(self, mock_fetch):
        """Test multi-page fetch raises error when first page fails."""
        mock_logger = MagicMock()
        mock_fetch.side_effect = Exception("API connection failed")

        with self.assertRaises(Exception) as ctx:
            main.fetch_iocs_multi_page(
                MagicMock(), {"limit": 1000}, 100 * 1024 * 1024, 300, mock_logger
            )

        self.assertIn("API connection failed", str(ctx.exception))

    @patch("main.fetch_iocs_from_anomali")
    @patch("main.extract_next_token_from_meta")
    def test_fetch_iocs_multi_page_error_later_page_returns_accumulated(self, mock_extract, mock_fetch):
        """Test multi-page fetch returns accumulated IOCs when a later page fails."""
        mock_logger = MagicMock()

        mock_fetch.side_effect = [
            ([{"id": 1, "itype": "ip", "ip": "1.1.1.1"}], {"next": "http://example.com?search_after=100"}),
            Exception("API timeout on page 2"),
        ]
        mock_extract.return_value = "100"

        iocs, meta, fetch_error = main.fetch_iocs_multi_page(
            MagicMock(), {"limit": 1000}, 100 * 1024 * 1024, 300, mock_logger
        )

        self.assertEqual(len(iocs), 1)
        self.assertEqual(iocs[0]["ip"], "1.1.1.1")
        self.assertIsNotNone(fetch_error)
        self.assertIn("API timeout on page 2", fetch_error)

    @patch("main.fetch_iocs_from_anomali")
    @patch("main.extract_next_token_from_meta")
    def test_fetch_iocs_multi_page_updates_search_after(self, mock_extract, mock_fetch):
        """Test multi-page fetch correctly updates search_after param between pages."""
        mock_logger = MagicMock()

        mock_fetch.side_effect = [
            ([{"id": 1}], {"next": "http://example.com?search_after=100"}),
            ([{"id": 2}], {}),
        ]
        mock_extract.side_effect = ["token_page1", None]

        iocs, meta, fetch_error = main.fetch_iocs_multi_page(
            MagicMock(), {"limit": 1000, "search_after": "initial"}, 100 * 1024 * 1024, 300, mock_logger
        )

        # Verify page 2 was called with updated search_after
        call_args = mock_fetch.call_args_list
        page2_params = call_args[1][0][1]  # Second call, positional args, params dict
        self.assertEqual(page2_params["search_after"], "token_page1")

    def test_max_batch_size_mb_clamping(self):
        """Test max_batch_size_mb parameter clamping via on_post: max(1, min(50, val))."""
        test_cases = [
            (0, 1),       # Zero → clamped to floor 1
            (-5, 1),      # Negative → clamped to floor 1
            (1, 1),       # At lower bound
            (25, 25),     # Within range
            (50, 50),     # At upper bound
            (200, 50),    # Above upper bound → clamped to 50
        ]
        for input_val, expected in test_cases:
            mock_logger = MagicMock()
            request = Request()
            request.body = {"type": "ip", "max_batch_size_mb": input_val}
            try:
                main.on_post(request, _config=None, logger=mock_logger)
            except Exception:  # pylint: disable=broad-exception-caught
                pass
            logged = [str(c) for c in mock_logger.info.call_args_list]
            self.assertTrue(
                any(f"max_batch_size_mb={expected}" in l for l in logged),
                f"max_batch_size_mb clamping({input_val}): expected {expected} in log, got: {logged}")

    def test_max_fetch_time_seconds_clamping(self):
        """Test max_fetch_time_seconds parameter clamping via on_post: max(30, min(600, val))."""
        test_cases = [
            (0, 30),      # Zero → clamped to floor 30
            (-10, 30),    # Negative → clamped to floor 30
            (15, 30),     # Below lower bound → clamped to 30
            (30, 30),     # At lower bound
            (120, 120),   # Within range
            (600, 600),   # At upper bound
            (900, 600),   # Above upper bound → clamped to 600
        ]
        for input_val, expected in test_cases:
            mock_logger = MagicMock()
            request = Request()
            request.body = {"type": "ip", "max_fetch_time_seconds": input_val}
            try:
                main.on_post(request, _config=None, logger=mock_logger)
            except Exception:  # pylint: disable=broad-exception-caught
                pass
            logged = [str(c) for c in mock_logger.info.call_args_list]
            self.assertTrue(
                any(f"max_fetch_time_seconds={expected}" in l for l in logged),
                f"max_fetch_time_seconds clamping({input_val}): expected {expected} in log, got: {logged}")


if __name__ == "__main__":
    unittest.main()
