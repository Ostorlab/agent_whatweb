# Behavioral check for the Pika plugin's runtime bootstrap and release.
#
# Usage: ruby plugin_pika_check.rb <plugins directory>
# Exits 1 if a genuine Pika landing does not match, a lookalike matches, or the
# release is not read. When WHATWEB_BINARY is set, the fixtures are also run
# through the real WhatWeb runtime.

require_relative "whatweb_plugin_stub"

FIXTURES = File.join(__dir__, "fixtures", "pika")

REAL_030 = File.read(File.join(FIXTURES, "landing-0.3.0.html"))
REAL_031 = File.read(File.join(FIXTURES, "landing-0.3.1.html"))
DEV_UNVERSIONED = File.read(File.join(FIXTURES, "landing-dev.html"))
SUFFIXED_RELEASE = REAL_030.sub('"version":"0.3.0"', '"version":"0.3.0-rc1"')

TITLE_ONLY = <<~HTML
  <!doctype html><html><head><title>Pika Monitor</title></head>
  <body>Pika Monitor</body></html>
HTML

MARKER_NO_RUNTIME = <<~HTML
  <!doctype html><html><head><title>Generic</title></head>
  <body><script id="pika-runtime-config">window.Other=1;</script></body></html>
HTML

GENERIC_SYSTEM_VERSION = <<~HTML
  <!doctype html><html><head><title>Pika Monitor</title></head>
  <body><script id="app-config">window.App={"system":{"version":"1.0.0"}};</script>
  </body></html>
HTML

PROSE_ONLY = <<~HTML
  <!doctype html><html><head><title>Pika article</title></head>
  <body><p>Pika is a lightweight probe monitoring system.</p></body></html>
HTML

plugins_directory = ARGV[0] or abort "usage: ruby plugin_pika_check.rb <plugins directory>"
load File.join(plugins_directory, "pika.rb")
plugin = Plugin.plugins.fetch(0)
abort "expected plugin name Pika" unless plugin.name == "Pika"
abort "expected website https://github.com/pika-monitor/pika" unless plugin.website == "https://github.com/pika-monitor/pika"
abort "expected exactly two matches" unless plugin.matches.length == 2

def page_matched?(plugin, page)
  plugin.matches.any? do |match|
    next false unless match[:search] == "body"
    next false if match[:url]

    # WhatWeb treats a version-only match as a detection when its regexp
    # matches the body, so the stub must do the same or a version regexp that
    # loses its product-specific anchor would pass here and fail at runtime.
    if match[:version] && match[:regexp].nil? && match[:text].nil?
      next !page.match(match[:version]).nil?
    end

    hit = false
    hit ||= page.match?(match[:regexp]) if match[:regexp].is_a?(Regexp)
    hit ||= page.include?(match[:text]) if match[:text].is_a?(String)
    hit
  end
end

def page_version(plugin, page)
  plugin.matches.each do |match|
    next unless match[:search] == "body" && match[:version]

    hit = page.match(match[:version])
    return hit[1] if hit
  end
  nil
end

cases = {
  "real 0.3.0 landing" => [REAL_030, true, "0.3.0"],
  "real 0.3.1 landing" => [REAL_031, true, "0.3.1"],
  "dev build without a dotted release" => [DEV_UNVERSIONED, true, nil],
  "suffixed release is identified without a truncated version" => [SUFFIXED_RELEASE, true, nil],
  "title only" => [TITLE_ONLY, false, nil],
  "runtime container without the Pika bootstrap" => [MARKER_NO_RUNTIME, false, nil],
  "generic system.version document without the Pika bootstrap" => [GENERIC_SYSTEM_VERSION, false, nil],
  "product prose only" => [PROSE_ONLY, false, nil],
}

failures = cases.filter_map do |name, (body, expected, expected_version)|
  actual = page_matched?(plugin, body)
  version = page_version(plugin, body)
  problems = []
  problems << "expected product #{expected}, got #{actual}" if actual != expected
  problems << "expected version #{expected_version.inspect}, got #{version.inspect}" if version != expected_version
  "#{name}: #{problems.join('; ')}" unless problems.empty?
end

if failures.empty?
  puts "plugin_pika_check: all #{cases.length} cases passed"
else
  warn failures.join("\n")
  exit 1
end

if ENV.key?("WHATWEB_BINARY")
  require_relative "whatweb_runtime_check"
  check_whatweb_runtime("Pika", "pika.rb", cases, plugins_directory)
end
