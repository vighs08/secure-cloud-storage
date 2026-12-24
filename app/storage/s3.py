"""Private S3 storage. This module receives ciphertext only."""
from contextlib import closing, contextmanager
from uuid import UUID

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from ..uploads import MAX_BYTES

PUBLIC_BLOCKS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")


class S3Storage:
    def __init__(self, bucket, region):
        self.bucket = bucket
        self.region = region

    @contextmanager
    def private_object(self, file_id):
        # No credentials or network access needed until an S3 file is used.
        try:
            client = boto3.client("s3", region_name=self.region)
            result = client.get_public_access_block(Bucket=self.bucket)
            settings = result.get("PublicAccessBlockConfiguration", {})
            if not all(settings.get(name) is True for name in PUBLIC_BLOCKS):
                raise OSError("Bucket public access is not fully blocked.")
            yield client, {"Bucket": self.bucket, "Key": f"encrypted/{UUID(file_id)}.enc"}
        except (BotoCoreError, ClientError) as error:
            raise OSError("Private S3 operation unavailable.") from error

    def put(self, file_id, ciphertext):
        with self.private_object(file_id) as (client, obj):
            client.put_object(**obj, Body=ciphertext, IfNoneMatch="*",
                              ContentType="application/octet-stream")

    def read(self, file_id):
        with self.private_object(file_id) as (client, obj):
            with closing(client.get_object(**obj)["Body"]) as stream:
                return stream.read(MAX_BYTES + 17)

    def delete(self, file_id):
        with self.private_object(file_id) as (client, obj):
            client.delete_object(**obj)
