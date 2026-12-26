# Behavioral check for the Adminer plugin's login-page fingerprint and version.
#
# Usage: ruby plugin_adminer_check.rb <plugins directory>
# Exits 1 if a real Adminer page does not match, a version is not extracted, or
# a lookalike matches.
#
# When WHATWEB_BINARY is set, each fixture is also replayed through the
# installed WhatWeb runtime (see tests/whatweb_runtime_check.rb).

require_relative "whatweb_plugin_stub"

REAL_633 = <<~HTML
  <!DOCTYPE html><html><head><title>Login - 127.0.0.1 - Adminer</title></head>
  <body><form method='post'>
  <input type='hidden' name='token' value='abc:def'>
  <select name='auth[driver]' data-onchange='loginDriver()'><option value="server" selected>MySQL / MariaDB<option value="pgsql">PostgreSQL</select>
  <input name='auth[db]'>
  </form>
  <h1><a href='https://www.adminer.org/' target="_blank" rel="noreferrer noopener" id='h1'><img src='?file=logo.svg&amp;version=6.3.3+156be92a' width='24' height='24' alt='' id='logo'>Adminer</a> <span class='version'>6.3.3 <a href='https://www.adminer.org/#download' id='version'>download</a></span></h1>
  <script nonce="x">onload = partial(verifyVersion, '6.3.3');</script>
  <link rel='stylesheet' href='?file=default.css&amp;version=6.3.3+156be92a'>
  </body></html>
HTML

REAL_634 = REAL_633.gsub("6.3.3", "6.3.4")
BLOG = <<~HTML
  <html><head><title>Adminer news</title></head><body>
  <h1>Adminer 6.3.4 released</h1><p>Our favourite database tool.</p>
  </body></html>
HTML
GENERIC_LOGIN = <<~HTML
  <html><head><title>Login</title></head><body>
  <form method='post'><input type='hidden' name='token' value='x'>
  <select name='auth[driver]'><option value="mysql">MySQL</option></select>
  </form></body></html>
HTML
DOCS_CODE_SAMPLE = <<~HTML
  <!doctype html><html><head><title>Adminer configuration</title></head>
  <body><pre>&lt;h1&gt;&lt;a href='https://www.adminer.org/'&gt;Adminer&lt;/a&gt; &lt;span class='version'&gt;6.3.3&lt;/span&gt;</pre></body></html>
HTML
RAW_VERSION_SPAN = <<~HTML
  <!doctype html><html><head><title>Status</title></head>
  <body><p>Release <span class='version'>1.2.3</span></p></body></html>
HTML
RAW_VERSION_SCRIPT = <<~HTML
  <!doctype html><html><head><title>Status</title></head>
  <body><script>verifyVersion, '1.2.3';</script></body></html>
HTML
RAW_DEFAULT_CSS = <<~HTML
  <!doctype html><html><head><title>Status</title>
  <link rel='stylesheet' href='?file=default.css&amp;version=1.2.3'></head>
  <body></body></html>
HTML

plugins_directory = ARGV[0] or abort "usage: ruby plugin_adminer_check.rb <plugins directory>"
load File.join(plugins_directory, "adminer_php.rb")
plugin = Plugin.plugins.fetch(0)
abort "expected plugin name Adminer" unless plugin.name == "Adminer"
abort "expected website https://www.adminer.org/" unless plugin.website == "https://www.adminer.org/"

def page_matched?(plugin, page)
  plugin.matches.any? do |match|
    next false unless match[:search] == "body"
    hit = false
    hit ||= page.match?(match[:regexp]) if match[:regexp].is_a?(Regexp)
    hit ||= page.match?(match[:version]) if match[:version].is_a?(Regexp)
    hit ||= page.include?(match[:text]) if match[:text].is_a?(String)
    hit
  end
end

def versions_for(plugin, page)
  plugin.matches.flat_map do |match|
    next [] unless match[:search] == "body" && match[:version].is_a?(Regexp)
    page.scan(match[:version]).flatten.compact
  end.sort.uniq
end

cases = {
  "Adminer 6.3.3 login page" => [REAL_633, true, "6.3.3"],
  "Adminer 6.3.4 login page" => [REAL_634, true, "6.3.4"],
  "Adminer blog page" => [BLOG, false, nil],
  "generic login page" => [GENERIC_LOGIN, false, nil],
  "documentation code sample" => [DOCS_CODE_SAMPLE, false, nil],
  "raw version span" => [RAW_VERSION_SPAN, false, nil],
  "raw version script" => [RAW_VERSION_SCRIPT, false, nil],
  "raw default CSS version" => [RAW_DEFAULT_CSS, false, nil],
}

failures = cases.filter_map do |name, (body, expected, expected_version)|
  problems = []
  matched = page_matched?(plugin, body)
  problems << "expected match=#{expected}, got #{matched}" if matched != expected
  versions = versions_for(plugin, body)
  expected_versions = expected_version.nil? ? [] : [expected_version]
  problems << "expected versions #{expected_versions.inspect}, got #{versions.inspect}" if versions != expected_versions
  "#{name}: #{problems.join('; ')}" unless problems.empty?
end

if failures.empty?
  puts "plugin_adminer_check: all #{cases.length} cases passed"
else
  warn failures.join("\n")
  exit 1
end

# Exercise the installed WhatWeb runtime when integration checks are enabled.
if ENV.key?("WHATWEB_BINARY")
  require_relative "whatweb_runtime_check"
  check_whatweb_runtime("Adminer", "adminer_php.rb", cases, plugins_directory)
end
