# Behavioral check for the NocoBase plugin's runtime-configuration markers.
#
# Usage: ruby plugin_nocobase_check.rb <plugins directory>
# Exits 1 if a genuine NocoBase landing does not match, or a lookalike does.

require_relative "whatweb_plugin_stub"

VULNERABLE_2_2_56 = <<~HTML
  <!DOCTYPE html>
  <html>

  <head>
    <meta charset="UTF-8" />
    <title>Loading...</title>
  <link rel="stylesheet" href="/global.css"><script>window['__webpack_public_path__'] = '';
  window['__nocobase_public_path__'] = '/';
  window['__nocobase_modern_client_prefix__'] = 'v';
  window['__nocobase_api_base_url__'] = '/api/';
  window['__nocobase_api_client_storage_prefix__'] = 'NOCOBASE_';
  window['__nocobase_api_client_storage_type__'] = 'localStorage';</script><script src="/browser-checker.js?v=1"></script><script type="module" src="/assets/runtime-a6c61a78.js"></script></head>
  <body><div id="root"></div></body>
  </html>
HTML

FIXED_2_2_57 = VULNERABLE_2_2_56.sub("/assets/runtime-a6c61a78.js", "/assets/runtime-ffffff01.js")
abort "the fixed landing fixture must differ from the vulnerable one" if FIXED_2_2_57 == VULNERABLE_2_2_56

PREFIX_LANDING = VULNERABLE_2_2_56
  .sub("window['__nocobase_public_path__'] = '/';", "window['__nocobase_public_path__'] = '/console/';")
  .sub("window['__nocobase_api_base_url__'] = '/api/';", "window['__nocobase_api_base_url__'] = '/console/api';")

TITLE_ONLY = "<!DOCTYPE html><html><head><title>Loading...</title></head><body>NocoBase</body></html>"
ONE_MARKER = "<!DOCTYPE html><html><head><script>window['__nocobase_public_path__'] = '/';</script></head><body></body></html>"
PROSE_ONLY = "<!DOCTYPE html><html><head><title>NocoBase docs</title></head><body>window['__nocobase_public_path__'] is described here.</body></html>"
OTHER_PRODUCT = "<!DOCTYPE html><html><head><script>window['__nocobase_like_prefix__'] = 'x';</script></head><body></body></html>"

plugins_directory = ARGV[0] or abort "usage: ruby plugin_nocobase_check.rb <plugins directory>"
load File.join(plugins_directory, "nocobase.rb")

plugin = Plugin.plugins.fetch(0)
body_match = plugin.matches.find { |match| match[:search] == "body" }
abort "expected a body match" if body_match.nil?

body_regexp = Regexp.new(body_match[:regexp])

cases = {
  "real 2.2.56 landing" => [VULNERABLE_2_2_56, true],
  "real 2.2.57 landing" => [FIXED_2_2_57, true],
  "real /console prefix landing" => [PREFIX_LANDING, true],
  "title-only page" => [TITLE_ONLY, false],
  "single runtime marker" => [ONE_MARKER, false],
  "prose mention of a marker" => [PROSE_ONLY, false],
  "unrelated product assignment" => [OTHER_PRODUCT, false],
}

failures = cases.filter_map do |name, (body, expected)|
  actual = !body.scan(body_regexp).empty?
  "#{name}: expected #{expected}, got #{actual}" if actual != expected
end

if failures.empty?
  puts "plugin_nocobase_check: all #{cases.length} cases passed"
else
  warn failures.join("\n")
  exit 1
end

# Exercise the installed WhatWeb runtime when integration checks are enabled.
if ENV.key?("WHATWEB_BINARY")
  require_relative "whatweb_runtime_check"
  runtime_cases = {
    "nocobase-2.2.56" => [VULNERABLE_2_2_56, true, nil],
    "nocobase-2.2.57" => [FIXED_2_2_57, true, nil],
    "nocobase-prefix" => [PREFIX_LANDING, true, nil],
    "title-only" => [TITLE_ONLY, false, nil],
    "single-marker" => [ONE_MARKER, false, nil],
    "prose-marker" => [PROSE_ONLY, false, nil],
    "other-product" => [OTHER_PRODUCT, false, nil],
  }
  check_whatweb_runtime("NocoBase", "nocobase.rb", runtime_cases, plugins_directory)
end
