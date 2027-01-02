# Behavioral checks for the CloudCmd web-editor fingerprints.
#
# Usage: ruby plugin_cloudcmd_editors_check.rb <plugins directory> [product]
# All four plugins are loaded together, as the Dockerfile installs them, and
# each fixture must match exactly the expected set of products. Exits 1 if a
# fixture matches the wrong product set or if a product plugin defines a
# version matcher (version extraction is a gap).
# When WHATWEB_BINARY is set, the fixtures are also run through the real
# WhatWeb runtime with all four plugins installed together.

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
      "real Edward landing" => [landing("Edward", "/edward/edward.js"), ["Edward"]],
      "Edward title only" => [title_only("Edward"), []],
      "Edward script only" => [script_only("/edward/edward.js"), []],
    },
  },
  "dword" => {
    "file" => "dword.rb",
    "name" => "Dword",
    "cases" => {
      "real Dword landing" => [landing("Dword", "/dword/dword.js"), ["Dword"]],
      "Dword title only" => [title_only("Dword"), []],
      "Dword script only" => [script_only("/dword/dword.js"), []],
      "Qword landing is not Dword" => [landing("Dword", "/qword/qword.js"), ["Qword"]],
      "mixed Dword title with Edward script" => [landing("Dword", "/edward/edward.js"), []],
    },
  },
  "deepword" => {
    "file" => "deepword.rb",
    "name" => "Deepword",
    "cases" => {
      "real Deepword landing" => [landing("Deepword", "/deepword/deepword.js"), ["Deepword"]],
      "Deepword title only" => [title_only("Deepword"), []],
      "Deepword script only" => [script_only("/deepword/deepword.js"), []],
    },
  },
  "qword" => {
    "file" => "qword.rb",
    "name" => "Qword",
    "cases" => {
      "real Qword landing with shipped Dword title" => [
        landing("Dword", "/qword/qword.js"), ["Qword"]
      ],
      "Qword landing with corrected Qword title" => [
        landing("Qword", "/qword/qword.js"), ["Qword"]
      ],
      "Qword title only (shipped Dword title)" => [title_only("Dword"), []],
      "Qword title only (Qword title)" => [title_only("Qword"), []],
      "Qword script only" => [script_only("/qword/qword.js"), []],
      "Dword landing is not Qword" => [landing("Dword", "/dword/dword.js"), ["Dword"]],
    },
  },
}.freeze

plugins_directory = ARGV[0] or abort "usage: ruby plugin_cloudcmd_editors_check.rb <plugins directory> [product]"
requested = ARGV[1]
selected = requested.nil? ? PRODUCTS : PRODUCTS.slice(requested)
abort "unknown CloudCmd editor product: #{requested}" if selected.empty?

failures = []
body_regexps = {}
PRODUCTS.each do |key, spec|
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
  else
    body_regexps[spec.fetch("name")] = body_match[:regexp]
  end
end

selected.each_value do |spec|
  spec.fetch("cases").each do |name, (body, expected_products)|
    matched_products = body_regexps.filter_map do |product_name, body_regexp|
      product_name unless body.scan(body_regexp).empty?
    end.sort
    expected = expected_products.sort
    unless matched_products == expected
      failures << "#{name}: expected products #{expected.inspect}, got #{matched_products.inspect}"
    end
  end
end

if ENV.key?("WHATWEB_BINARY")
  require_relative "whatweb_runtime_check"
  runtime_cases = {}
  selected.each_value do |spec|
    spec.fetch("cases").each do |name, (body, expected_products)|
      runtime_cases[name] = [body, expected_products, nil]
    end
  end
  check_whatweb_runtime(
    PRODUCTS.values.map { |spec| spec.fetch("name") },
    PRODUCTS.values.map { |spec| spec.fetch("file") },
    runtime_cases,
    plugins_directory
  )
end

if failures.empty?
  puts "plugin_cloudcmd_editors_check: all #{selected.length} product(s) passed"
else
  warn failures.join("\n")
  exit 1
end
