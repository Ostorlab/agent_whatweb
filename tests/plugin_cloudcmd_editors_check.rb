# Behavioral checks for the CloudCmd web-editor fingerprints.
#
# Usage: ruby plugin_cloudcmd_editors_check.rb <plugins directory> [product]
# Exits 1 if a genuine product landing does not match, if a lookalike does, or
# if a product plugin defines a version matcher (version extraction is a gap).
# When WHATWEB_BINARY is set, the fixtures are also run through the real
# WhatWeb runtime.

require_relative "whatweb_plugin_stub"

def landing(title, script_path)
  "<!doctype html><html><head><title>#{title}</title></head>" \
    "<body><div data-name=\"js-edit\"></div>" \
    "<script src=\"#{script_path}\"></script></body></html>"
end

def title_only(title)
  "<!doctype html><html><head><title>#{title}</title></head>" \
    "<body><p>#{title} editor</p></body></html>"
end

def script_only(script_path)
  "<!doctype html><html><head><title>Dashboard</title></head>" \
    "<body><script src=\"#{script_path}\"></script></body></html>"
end

PRODUCTS = {
  "edward" => {
    "file" => "edward.rb",
    "name" => "Edward",
    "cases" => {
      "real Edward landing" => [landing("Edward", "/edward/edward.js"), true],
      "Edward title only" => [title_only("Edward"), false],
      "Edward script only" => [script_only("/edward/edward.js"), false],
    },
  },
  "dword" => {
    "file" => "dword.rb",
    "name" => "Dword",
    "cases" => {
      "real Dword landing" => [landing("Dword", "/dword/dword.js"), true],
      "Dword title only" => [title_only("Dword"), false],
      "Dword script only" => [script_only("/dword/dword.js"), false],
    },
  },
  "deepword" => {
    "file" => "deepword.rb",
    "name" => "Deepword",
    "cases" => {
      "real Deepword landing" => [landing("Deepword", "/deepword/deepword.js"), true],
      "Deepword title only" => [title_only("Deepword"), false],
      "Deepword script only" => [script_only("/deepword/deepword.js"), false],
    },
  },
  "qword" => {
    "file" => "qword.rb",
    "name" => "Qword",
    "cases" => {
      "real Qword landing with shipped Dword title" => [
        landing("Dword", "/qword/qword.js"), true
      ],
      "Qword landing with corrected Qword title" => [
        landing("Qword", "/qword/qword.js"), true
      ],
      "Qword title only (shipped Dword title)" => [title_only("Dword"), false],
      "Qword title only (Qword title)" => [title_only("Qword"), false],
      "Qword script only" => [script_only("/qword/qword.js"), false],
      "Dword landing is not Qword" => [landing("Dword", "/dword/dword.js"), false],
    },
  },
}.freeze

plugins_directory = ARGV[0] or abort "usage: ruby plugin_cloudcmd_editors_check.rb <plugins directory> [product]"
requested = ARGV[1]
selected = requested.nil? ? PRODUCTS : PRODUCTS.slice(requested)
abort "unknown CloudCmd editor product: #{requested}" if selected.empty?

failures = []
selected.each do |key, spec|
  before = Plugin.plugins.length
  load File.join(plugins_directory, spec.fetch("file"))
  plugin = Plugin.plugins.fetch(before)
  failures << "#{key}: expected plugin name #{spec.fetch('name')}, got #{plugin.name.inspect}" unless plugin.name == spec.fetch("name")
  if plugin.matches.any? { |match| match[:version] }
    failures << "#{key}: unexpected version matcher (version extraction is a gap)"
  end
  body_match = plugin.matches.find { |match| match[:search] == "body" }
  if body_match.nil? || !body_match[:regexp].is_a?(Regexp)
    failures << "#{key}: expected a body regexp match"
    next
  end
  body_regexp = body_match[:regexp]
  spec.fetch("cases").each do |name, (body, expected)|
    actual = !body.scan(body_regexp).empty?
    failures << "#{name}: expected #{expected}, got #{actual}" if actual != expected
  end
  if ENV.key?("WHATWEB_BINARY")
    require_relative "whatweb_runtime_check"
    runtime_cases = spec.fetch("cases").transform_values { |(body, expected)| [body, expected, nil] }
    check_whatweb_runtime(spec.fetch("name"), spec.fetch("file"), runtime_cases, plugins_directory)
  end
end

if failures.empty?
  puts "plugin_cloudcmd_editors_check: all #{selected.length} product(s) passed"
else
  warn failures.join("\n")
  exit 1
end
