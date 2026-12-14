"""Store archive objects and manifests through the MinIO SDK."""

import asyncio

from minio.error import S3Error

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
        # The SDK pinned at 7.2.15 exposes conditional single-part PUT through this
        # low-level method. Use one atomic create, including on retries after a crash.
        headers = {"Content-Type": "application/json"}
        if not replace:
            headers["If-None-Match"] = "*"
        try:
            result = client._put_object(BUCKET, key, body, headers)
        except S3Error as exc:
            if replace or exc.code != "PreconditionFailed":
                raise
            result = client.stat_object(BUCKET, key)
        if not result.version_id:
            raise ValueError("Archive versioning is required")
        if self._read(node, key, result.version_id) != body:
            raise ValueError("Archive write verification failed")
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
