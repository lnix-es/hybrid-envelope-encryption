"""Tests contra OpenBao y S3 reales. Requieren `docker compose up -d --wait`."""
import os
import re
import secrets
import subprocess
import unittest
from unittest import mock

import envelope
from envelope import BUCKET, EnvelopeError

SECRET = b"IBAN ES00 0000 0000 0000"


class EnvelopeTest(unittest.TestCase):
    def setUp(self):
        # Un dominio nuevo por test: aislados entre sí y repetibles.
        self.domain = "t" + secrets.token_hex(4)
        out = subprocess.run(["./setup.sh", self.domain], check=True, capture_output=True, text=True).stdout
        self.tokens = dict(re.findall(r"export (\w+)_TOKEN=(\S+)", out))
        self.tokens["ROOT"] = os.environ["BAO_ROOT_TOKEN"]
        self.s3 = envelope.s3_client()
        self.name = f"{self.domain}/a.txt"
        self.as_role("WRITER", envelope.put, self.s3, self.name, SECRET)

    def as_role(self, role, function, *args, **kwargs):
        with mock.patch.dict(os.environ, BAO_TOKEN=self.tokens[role]):
            return function(*args, **kwargs)

    def read(self, name=None):
        return self.as_role("READER", envelope.get, self.s3, name or self.name)

    def raw(self, name=None):
        response = self.s3.get_object(Bucket=BUCKET, Key=name or self.name)
        return response["Body"].read(), response["Metadata"]

    def store(self, name, body, metadata):
        self.s3.put_object(Bucket=BUCKET, Key=name, Body=body, Metadata=metadata)

    def admin(self, path, **body):
        return self.as_role("ROOT", envelope.transit, f"keys/{self.domain}", path, **body)

    def test_roundtrip(self):
        self.assertEqual(self.read(), SECRET)

    def test_bucket_leak_reveals_nothing(self):
        body, metadata = self.raw()
        self.assertNotIn(SECRET, body)
        self.assertEqual(list(metadata), ["dek"])
        self.assertTrue(metadata["dek"].startswith("vault:v1:"))
        with mock.patch.dict(os.environ, BAO_TOKEN="robado"), self.assertRaisesRegex(EnvelopeError, "403"):
            envelope.get(self.s3, self.name)

    def test_roles_are_separated(self):
        for role in ("WRITER", "ROTATOR"):
            with self.subTest(role), self.assertRaisesRegex(EnvelopeError, "403"):
                self.as_role(role, envelope.get, self.s3, self.name)
        with self.assertRaisesRegex(EnvelopeError, "403"):
            self.as_role("READER", envelope.put, self.s3, self.name, b"x")

    def test_tampering_is_detected(self):
        body, metadata = self.raw()
        self.store(self.name, body[:-1] + bytes([body[-1] ^ 1]), metadata)
        with self.assertRaisesRegex(EnvelopeError, "manipulado"):
            self.read()

    def test_moved_object_is_detected(self):
        other = f"{self.domain}/b.txt"
        self.store(other, *self.raw())
        with self.assertRaisesRegex(EnvelopeError, "manipulado"):
            self.read(other)

    def test_rotation_rewraps_without_touching_data(self):
        body, old = self.raw()
        self.admin("rotate")
        self.assertEqual(self.as_role("ROTATOR", envelope.rewrap, self.s3, self.domain), 1)
        new_body, new = self.raw()
        self.assertEqual(new_body, body)
        self.assertTrue(new["dek"].startswith("vault:v2:"))
        self.admin("config", min_decryption_version=2)
        self.assertEqual(self.read(), SECRET)
        # Una copia antigua del bucket ya no sirve ni con un token de lectura válido.
        self.store(self.name, body, old)
        with self.assertRaisesRegex(EnvelopeError, "too old"):
            self.read()

    def test_crypto_shredding(self):
        self.admin("config", deletion_allowed=True)
        subprocess.run(
            ["docker", "compose", "exec", "-T", "-e", f"BAO_TOKEN={self.tokens['ROOT']}", "openbao",
             "bao", "delete", f"transit/keys/{self.domain}"], check=True, capture_output=True)
        self.raw()  # el objeto cifrado sigue en la nube
        with self.assertRaisesRegex(EnvelopeError, "OpenBao rechaza"):
            self.read()

    def test_bad_names_and_plain_http_are_rejected(self):
        for name in ("sin-dominio", "../sys/x", "Mayus/x", "dominio/"):
            with self.subTest(name), self.assertRaisesRegex(EnvelopeError, "nombre no válido"):
                envelope.put(self.s3, name, b"x")
        with mock.patch.dict(os.environ, BAO_ADDR="http://bao.example.com"):
            with self.assertRaisesRegex(EnvelopeError, "https"):
                envelope.get(self.s3, self.name)


if __name__ == "__main__":
    unittest.main()
