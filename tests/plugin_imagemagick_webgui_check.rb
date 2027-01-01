# Behavioral check for the ImageMagick WebGUI fingerprint.
#
# Usage: ruby plugin_imagemagick_webgui_check.rb <plugins directory>
# Exits 1 if the real landing/backend pages do not match, a partial or prose
# lookalike matches, or the plugin extracts a version. When WHATWEB_BINARY is
# set, the fixtures are also run through the real WhatWeb runtime.

require_relative "whatweb_plugin_stub"

FIXTURES = File.join(__dir__, "fixtures", "imagemagick_webgui")

LANDING = File.read(File.join(FIXTURES, "landing-v119.html"))
HREF_FIRST_LANDING = File.read(File.join(FIXTURES, "landing-manifest-href-first.html"))
BACKEND_ROOT = File.read(File.join(FIXTURES, "backend-root.json"))
TITLE_ONLY = File.read(File.join(FIXTURES, "title-only.html"))
WRONG_TITLE = File.read(File.join(FIXTURES, "wrong-title.html"))
DESCRIPTION_ONLY = File.read(File.join(FIXTURES, "description-only.html"))
MANIFEST_ONLY = File.read(File.join(FIXTURES, "manifest-only.html"))
PROSE = File.read(File.join(FIXTURES, "prose.html"))
BACKEND_INCOMPLETE = File.read(File.join(FIXTURES, "backend-incomplete.json"))
BACKEND_WRONG_NAME = File.read(File.join(FIXTURES, "backend-wrong-name.json"))
EMPTY = ""

plugins_directory = ARGV[0] or abort "usage: ruby plugin_imagemagick_webgui_check.rb <plugins directory>"
load File.join(plugins_directory, "imagemagick_webgui.rb")
plugin = Plugin.plugins.fetch(0)
abort "expected plugin name ImageMagick WebGUI" unless plugin.name == "ImageMagick WebGUI"
abort "expected website https://github.com/PrzemekSkw/imagemagick-webui" unless plugin.website == "https://github.com/PrzemekSkw/imagemagick-webui"
abort "expected exactly two matches" unless plugin.matches.length == 2
abort "expected no version matcher" if plugin.matches.any? { |match| match.key?(:version) }

def page_matched?(plugin, page)
  plugin.matches.any? do |match|
    next false unless match[:search] == "body"
    next false if match[:url]

    hit = false
    hit ||= page.match?(match[:regexp]) if match[:regexp].is_a?(Regexp)
    hit ||= page.include?(match[:text]) if match[:text].is_a?(String)
    hit
  end
end

TEXT_PLAIN = "text/plain; charset=utf-8"
HTML_TYPE = "text/html; charset=utf-8"
JSON_TYPE = "application/json"

cases = {
  "real ImageMagick WebGUI landing (v1.1.9 and v1.1.10 share the markup)" => [LANDING, true, HTML_TYPE],
  "landing with manifest href before rel" => [HREF_FIRST_LANDING, true, HTML_TYPE],
  "real ImageMagick WebGUI backend API root" => [BACKEND_ROOT, true, JSON_TYPE],
  "title-only lookalike" => [TITLE_ONLY, false, HTML_TYPE],
  "description and manifest with wrong title" => [WRONG_TITLE, false, HTML_TYPE],
  "title and description without manifest" => [DESCRIPTION_ONLY, false, HTML_TYPE],
  "title and manifest without description" => [MANIFEST_ONLY, false, HTML_TYPE],
  "prose page mentioning ImageMagick WebGUI" => [PROSE, false, HTML_TYPE],
  "backend root missing docs" => [BACKEND_INCOMPLETE, false, JSON_TYPE],
  "backend root with another product name" => [BACKEND_WRONG_NAME, false, JSON_TYPE],
  "empty body" => [EMPTY, false, TEXT_PLAIN],
}

failures = cases.filter_map do |name, (body, expected, _content_type)|
  actual = page_matched?(plugin, body)
  "#{name}: expected product #{expected}, got #{actual}" if actual != expected
end

if failures.empty?
  puts "plugin_imagemagick_webgui_check: all #{cases.length} cases passed"
else
  warn failures.join("\n")
  exit 1
end

if ENV.key?("WHATWEB_BINARY")
  require_relative "whatweb_runtime_check"
  runtime_cases = cases.to_h do |name, (body, expected, content_type)|
    [name, [body, expected, nil, 200, content_type]]
  end
  check_whatweb_runtime("ImageMagick WebGUI", "imagemagick_webgui.rb", runtime_cases, plugins_directory)
end
