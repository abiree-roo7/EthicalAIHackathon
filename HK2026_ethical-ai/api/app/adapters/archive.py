"""Store archive objects and manifests through the MinIO SDK."""

import asyncio
import io

from minio.error import S3Error

from ..hklib import sha256_hex

BUCKET = "logs"
NODES = ("n1", "n2", "n3")


class Archive:
    def __init__(self, clients):
        self.clients = clients

    async def read(self, node, key, version_id=None):
        return await asyncio.to_thread(self._read, node, key, version_id)

    def _read(self, node, key, version_id=None):
        response = self.clients[node].get_object(BUCKET, key, version_id=version_id)
        try:
            return response.read()
        finally:
            response.close()
            response.release_conn()

    async def put(self, node, key, body, *, replace=False):
        return await asyncio.to_thread(self._put, node, key, body, replace)

    def _put(self, node, key, body, replace):
        client = self.clients[node]
        # A crash can leave an object written while its database job is still pending.
        if not replace:
            try:
                existing = client.stat_object(BUCKET, key)
            except S3Error as error:
                if error.code not in {"NoSuchKey", "NoSuchObject", "NotFound"}:
                    raise
            else:
                if self._read(node, key, existing.version_id) != body:
                    raise ValueError("existing archive bytes differ")
                return existing.version_id
        result = client.put_object(BUCKET, key, io.BytesIO(body), len(body), content_type="application/json")
        if sha256_hex(self._read(node, key, result.version_id)) != sha256_hex(body):
            raise ValueError("archive write verification failed")
        return result.version_id

    async def latest_versions(self):
        # A new version or a delete marker must be checked even for a very old batch.
        def inventory():
            objects = self.clients["n1"].list_objects(
                BUCKET, prefix="batches/", recursive=True, include_version=True)
            return {obj.object_name: obj.version_id for obj in objects
                    if str(obj.is_latest).lower() == "true" and not obj.is_delete_marker}

        return await asyncio.to_thread(inventory)

    async def statistics(self, node):
        def measure():
            client = self.clients[node]
            count = size = 0
            for obj in client.list_objects(BUCKET, recursive=True):
                count += 1
                size += obj.size or 0
            mode = client.get_object_lock_config(BUCKET).mode if node != "n1" else None
            return count, size, mode

        return await asyncio.to_thread(measure)
