# Behavioral check for the Dolibarr ERP CRM login-page fingerprint.
#
# Usage: ruby plugin_dolibarr_check.rb <plugins directory>
# Exits 1 if the shared 24.0.4 landing does not match, a release is not
# extracted, or a lookalike matches. When WHATWEB_BINARY is set, the fixtures
# are also run through the real WhatWeb runtime.

require_relative "whatweb_plugin_stub"

FIXTURES = File.join(__dir__, "fixtures", "dolibarr")

SHARED_LANDING = File.read(File.join(FIXTURES, "landing-24.0.4.html"))
CUSTOM_TITLE = File.read(File.join(FIXTURES, "landing-custom-title-23.0.1.html"))
MISMATCHED_TITLE = File.read(File.join(FIXTURES, "landing-title-version-mismatch.html"))
TITLE_ONLY = File.read(File.join(FIXTURES, "title-only.html"))
PROSE = File.read(File.join(FIXTURES, "prose.html"))
ACTIONLOGIN_ONLY = File.read(File.join(FIXTURES, "actionlogin-only.html"))
WRONG_PRODUCT = File.read(File.join(FIXTURES, "wrong-product.html"))
EMPTY = File.read(File.join(FIXTURES, "empty.html"))

plugins_directory = ARGV[0] or abort "usage: ruby plugin_dolibarr_check.rb <plugins directory>"
load File.join(plugins_directory, "dolibarr.rb")
plugin = Plugin.plugins.fetch(0)
abort "expected plugin name Dolibarr ERP CRM" unless plugin.name == "Dolibarr ERP CRM"
abort "expected website https://www.dolibarr.org" unless plugin.website == "https://www.dolibarr.org"
abort "expected exactly one match" unless plugin.matches.length == 1

def product_matched?(plugin, page)
  plugin.matches.any? do |match|
    next false unless match[:search] == "body"
    next false if match[:url]

    hit = false
    hit ||= page.match?(match[:regexp]) if match[:regexp].is_a?(Regexp)
    hit ||= page.include?(match[:text]) if match[:text].is_a?(String)
    hit
  end
end

def version_of(plugin, page)
  plugin.matches.each do |match|
    next unless match[:search] == "body" && match[:version].is_a?(Regexp)

    found = page.match(match[:version])
    return found[1] unless found.nil?
  end
  nil
end

TEXT_PLAIN = "text/plain; charset=utf-8"
HTML_TYPE = "text/html; charset=utf-8"

cases = {
  "real Dolibarr 24.0.4 login (vulnerable and fixed serve the same landing page)" => [SHARED_LANDING, true, "24.0.4", HTML_TYPE],
  "custom application title 23.0.1" => [CUSTOM_TITLE, true, "23.0.1", HTML_TYPE],
  "runtime version extracted when it differs from the title" => [MISMATCHED_TITLE, true, "23.0.1", HTML_TYPE],
  "title-only lookalike" => [TITLE_ONLY, false, nil, HTML_TYPE],
  "prose page mentioning Dolibarr" => [PROSE, false, nil, HTML_TYPE],
  "actionlogin-only page" => [ACTIONLOGIN_ONLY, false, nil, HTML_TYPE],
  "another product with the same title release" => [WRONG_PRODUCT, false, nil, HTML_TYPE],
  "empty body" => [EMPTY, false, nil, TEXT_PLAIN],
}

failures = cases.filter_map do |name, (body, expected, expected_version, _content_type)|
  actual = product_matched?(plugin, body)
  actual_version = actual ? version_of(plugin, body) : nil
  if actual != expected || actual_version != expected_version
    "#{name}: expected #{expected}/#{expected_version.inspect}, got #{actual}/#{actual_version.inspect}"
  end
end

if failures.empty?
  puts "plugin_dolibarr_check: all #{cases.length} cases passed"
else
  warn failures.join("\n")
  exit 1
end

if ENV.key?("WHATWEB_BINARY")
  require_relative "whatweb_runtime_check"
  runtime_cases = cases.to_h do |name, (body, expected, expected_version, content_type)|
    [name, [body, expected, expected_version, 200, content_type]]
  end
  check_whatweb_runtime("Dolibarr ERP CRM", "dolibarr.rb", runtime_cases, plugins_directory)
end
