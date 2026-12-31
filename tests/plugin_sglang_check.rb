# Behavioral check for the SGLang root-banner fingerprint.
#
# Usage: ruby plugin_sglang_check.rb <plugins directory>
# Exits 1 if the default root banner does not match or a lookalike matches.
# When WHATWEB_BINARY is set, the fixtures are also run through the real
# WhatWeb runtime.

require_relative "whatweb_plugin_stub"

FIXTURES = File.join(__dir__, "fixtures", "sglang")

VULNERABLE_ROOT = File.read(File.join(FIXTURES, "root-0.5.20.txt"))
FIXED_ROOT = File.read(File.join(FIXTURES, "root-1.0.0.txt"))
OLLAMA_ROOT = File.read(File.join(FIXTURES, "ollama-root.txt"))

PROSE_PAGE = <<~HTML
  <!doctype html><html><head><title>SGLang docs</title></head>
  <body><p>SGLang is running on port 30000 in this example.</p></body></html>
HTML

HTML_MARKER_PAGE = <<~HTML
  <!doctype html><html><head><title>SGLang is running</title></head>
  <body><p>SGLang is running</p></body></html>
HTML

EMPTY = ""

plugins_directory = ARGV[0] or abort "usage: ruby plugin_sglang_check.rb <plugins directory>"
load File.join(plugins_directory, "sglang.rb")
plugin = Plugin.plugins.fetch(0)
abort "expected plugin name SGLang" unless plugin.name == "SGLang"
abort "expected website https://github.com/sgl-project/sglang" unless plugin.website == "https://github.com/sgl-project/sglang"
abort "expected exactly one match" unless plugin.matches.length == 1
abort "expected no version matcher" if plugin.matches.any? { |match| match.key?(:version) }

def page_matched?(plugin, page)
  plugin.matches.any? do |match|
    next false unless match[:search] == "body"
    next false if match[:url]

    if match[:version] && match[:regexp].nil? && match[:text].nil?
      next !page.match(match[:version]).nil?
    end

    hit = false
    hit ||= page.match?(match[:regexp]) if match[:regexp].is_a?(Regexp)
    hit ||= page.include?(match[:text]) if match[:text].is_a?(String)
    hit
  end
end

cases = {
  "SGLang 0.5.20 default root" => [VULNERABLE_ROOT, true, nil],
  "SGLang 1.0.0 default root" => [FIXED_ROOT, true, nil],
  "Ollama-compatible root" => [OLLAMA_ROOT, false, nil],
  "prose page mentioning SGLang" => [PROSE_PAGE, false, nil],
  "HTML page repeating the banner" => [HTML_MARKER_PAGE, false, nil],
  "empty body" => [EMPTY, false, nil],
}

failures = cases.filter_map do |name, (body, expected, expected_version)|
  actual = page_matched?(plugin, body)
  problems = []
  problems << "expected product #{expected}, got #{actual}" if actual != expected
  problems << "expected no extracted version, got #{expected_version.inspect}" unless expected_version.nil?
  "#{name}: #{problems.join('; ')}" unless problems.empty?
end

if failures.empty?
  puts "plugin_sglang_check: all #{cases.length} cases passed"
else
  warn failures.join("\n")
  exit 1
end

if ENV.key?("WHATWEB_BINARY")
  require_relative "whatweb_runtime_check"
  # The real root is text/plain, not HTML.
  runtime_cases = cases.transform_values do |body, expected, version|
    [body, expected, version, 200, "text/plain; charset=utf-8"]
  end
  check_whatweb_runtime("SGLang", "sglang.rb", runtime_cases, plugins_directory)
end
