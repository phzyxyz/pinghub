import assert from "node:assert/strict";
import test from "node:test";
import { cdnUrl } from "./src/cdnUrl.ts";

const host = "https://[::1]:9081";

test("asset names cannot change the query, fragment or folder hierarchy", () => {
  const path = "folder/a & b%2F?#'()*.txt";
  assert.equal(cdnUrl(host, "f", "assets", path),
    host + "/cdn/f/assets/folder/a%20%26%20b%252F%3F%23%27%28%29%2A.txt");
  const url = new URL(cdnUrl(host, "i", "assets", "€/#?.png", "small &w=800#part"));
  assert.equal(url.pathname, "/cdn/i/assets/%E2%82%AC/%23%3F.png");
  assert.deepEqual([...url.searchParams], [["preset", "small &w=800#part"]]);
  assert.equal(url.hash, "");
  assert.equal(cdnUrl("http://127.0.0.1:9081", "i", "cdn-2", "photo.jpg"),
    "http://127.0.0.1:9081/cdn/i/cdn-2/photo.jpg");
});

test("bad origins, names and path components produce no preview or copy target", () => {
  for (const base of ["", "data:,text", "file:///tmp", "//localhost", "https://user@localhost",
    host + "/prefix", host + "?test", host + "#test"]) {
    assert.equal(cdnUrl(base, "i", "images", "photo.jpg"), null);
  }
  for (const path of ["", ".", "a/../b", "/etc", "a//b", "a/.", "\ud800"]) {
    assert.equal(cdnUrl(host, "i", "images", path), null);
  }
  assert.equal(cdnUrl(host, "f", "../other", "photo.jpg"), null);
});
