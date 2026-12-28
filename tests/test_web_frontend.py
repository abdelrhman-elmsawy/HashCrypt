"""Integration tests for serving the packaged Astro dashboard through Flask."""

from __future__ import annotations

import re
import tempfile
import unittest
from pathlib import Path

from hashcrypt import webapp


@unittest.skipIf(webapp.Flask is None, "Flask web extra is not installed")
class AstroRouteTests(unittest.TestCase):
    def setUp(self) -> None:
        self.original_dist = webapp._ASTRO_DIST_DIR
        self.temp_dir = tempfile.TemporaryDirectory(prefix="hashcrypt-astro-test-")
        webapp._ASTRO_DIST_DIR = Path(self.temp_dir.name)
        self.client = webapp.app.test_client()

    def tearDown(self) -> None:
        webapp._ASTRO_DIST_DIR = self.original_dist
        self.temp_dir.cleanup()

    def test_root_serves_astro_index(self) -> None:
        (Path(self.temp_dir.name) / "index.html").write_text(
            "<!doctype html><title>Astro dashboard fixture</title>", encoding="utf-8"
        )
        with self.client.get("/") as response:
            self.assertEqual(response.status_code, 200)
            self.assertIn(b"Astro dashboard fixture", response.data)

    def test_changelog_serves_astro_page(self) -> None:
        page = Path(self.temp_dir.name) / "changelog" / "index.html"
        page.parent.mkdir(parents=True)
        page.write_text("<main>PROJECT RELEASE NOTES fixture</main>", encoding="utf-8")
        with self.client.get("/changelog") as response:
            self.assertEqual(response.status_code, 200)
            self.assertIn(b"PROJECT RELEASE NOTES", response.data)

    def test_static_build_assets_are_served(self) -> None:
        asset = Path(self.temp_dir.name) / "_assets" / "app.js"
        asset.parent.mkdir(parents=True)
        asset.write_text("window.hashcryptAstro = true;", encoding="utf-8")
        with self.client.get("/_assets/app.js") as response:
            self.assertEqual(response.status_code, 200)
            self.assertIn(b"hashcryptAstro", response.data)

    def test_public_backend_adapter_is_served(self) -> None:
        adapter = Path(self.temp_dir.name) / "backend-adapter.js"
        adapter.write_text("function createBackendAdapter() {}", encoding="utf-8")
        with self.client.get("/backend-adapter.js") as response:
            self.assertEqual(response.status_code, 200)
            self.assertIn(b"createBackendAdapter", response.data)

    def test_missing_asset_returns_not_found(self) -> None:
        with self.client.get("/_assets/missing.js") as response:
            self.assertEqual(response.status_code, 404)

    def test_non_read_methods_on_unknown_asset_paths_return_not_found(self) -> None:
        with self.client.delete("/_assets/missing.js") as response:
            self.assertEqual(response.status_code, 404)

    def test_asset_route_rejects_parent_directory_traversal(self) -> None:
        outside = Path(self.temp_dir.name).parent / f"{Path(self.temp_dir.name).name}-outside.txt"
        outside.write_text("must not be served", encoding="utf-8")
        try:
            with webapp.app.test_request_context("/../outside.txt"):
                response = webapp.app.view_functions["astro_asset"](f"../{outside.name}")
            self.assertEqual(response[1], 404)
        finally:
            outside.unlink(missing_ok=True)


@unittest.skipIf(webapp.Flask is None, "Flask web extra is not installed")
class InstalledAstroBundleTests(unittest.TestCase):
    def test_installed_package_serves_complete_astro_build(self) -> None:
        dist = Path(webapp.__file__).resolve().parent / "static" / "astro"
        self.assertTrue((dist / "index.html").is_file(), "Astro index missing from installed package")
        self.assertTrue((dist / "changelog" / "index.html").is_file(), "Astro changelog missing from installed package")
        self.assertTrue((dist / "backend-adapter.js").is_file(), "Astro backend adapter missing from installed package")

        client = webapp.app.test_client()
        with client.get("/") as response:
            self.assertEqual(response.status_code, 200)
            self.assertIn(b"<title>HashCrypt", response.data)
            self.assertIn(b"Security Operations", response.data)
            html = response.get_data(as_text=True)

        with client.get("/changelog") as changelog:
            self.assertEqual(changelog.status_code, 200)
            self.assertIn(b"PROJECT RELEASE NOTES", changelog.data)

        with client.get("/backend-adapter.js") as adapter:
            self.assertEqual(adapter.status_code, 200)
            self.assertIn(b"createBackendAdapter", adapter.data)

        asset_urls = re.findall(r'''(?:src|href|component-url|renderer-url)=["']([^"']*/_assets/[^"']+)["']''', html)
        self.assertTrue(asset_urls, "Astro HTML does not reference emitted assets")
        for asset_url in asset_urls:
            with client.get(asset_url) as asset_response:
                self.assertEqual(asset_response.status_code, 200, asset_url)
                self.assertTrue(asset_response.data, asset_url)


if __name__ == "__main__":
    unittest.main()
