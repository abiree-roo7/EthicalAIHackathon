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

    async def read(self, node, key):
        return await asyncio.to_thread(self._read, node, key)

    def _read(self, node, key):
        response = self.clients[node].get_object(BUCKET, key)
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
                if self._read(node, key) != body:
                    raise ValueError("existing archive bytes differ")
                return existing.version_id
        result = client.put_object(BUCKET, key, io.BytesIO(body), len(body), content_type="application/json")
        if sha256_hex(self._read(node, key)) != sha256_hex(body):
            raise ValueError("archive write verification failed")
        return result.version_id

    async def statistics(self, node):
        def measure():
            objects = list(self.clients[node].list_objects(BUCKET, recursive=True))
            return len(objects), sum(obj.size or 0 for obj in objects)

        return await asyncio.to_thread(measure)
