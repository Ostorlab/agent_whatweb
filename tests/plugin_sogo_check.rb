# Behavioral check for the SOGo plugin's landing markers.
#
# Usage: ruby plugin_sogo_check.rb <plugins directory>
# Exits 1 if a genuine SOGo landing does not match, or a lookalike does.
#
# When WHATWEB_BINARY is set, each fixture is also replayed through the
# installed WhatWeb runtime (see tests/whatweb_runtime_check.rb).

require_relative "whatweb_plugin_stub"

REAL_SOGO = <<~HTML
  <!DOCTYPE html>
  <html lang="en" xmlns="http://www.w3.org/1999/xhtml">
    <head>
      <title sg-default="SOGo">SOGo</title>
      <meta name="description" content="SOGo Web Interface" />
      <meta name="author" content="Inverse inc." />
      <meta name="robots" content="noindex, nofollow" />
      <link href="/SOGo.woa/WebServerResources/css/theme-default.css?lm=1791739629" rel="stylesheet" type="text/css" />
      <link href="/SOGo.woa/WebServerResources/css/styles.css?lm=1791739629" rel="stylesheet" type="text/css" />
    </head>
    <body><main class="view"><div id="loginContent">SOGo</div></main></body>
  </html>
HTML

REVERSED_DESCRIPTION = <<~HTML
  <!DOCTYPE html><html><head><title>SOGo</title>
  <meta content="SOGo Web Interface" name="description" />
  <meta name="author" content="Inverse inc." />
  <link href="/SOGo.woa/WebServerResources/css/styles.css" rel="stylesheet" />
  </head><body>SOGo</body></html>
HTML

REVERSED_AUTHOR = <<~HTML
  <!DOCTYPE html><html><head><title>SOGo</title>
  <meta name="description" content="SOGo Web Interface" />
  <meta content="Inverse inc." name="author" />
  <link href="/SOGo.woa/WebServerResources/css/styles.css" rel="stylesheet" />
  </head><body>SOGo</body></html>
HTML

PREFIXED_MOUNT = <<~HTML
  <!DOCTYPE html><html><head><title>SOGo</title>
  <meta name="description" content="SOGo Web Interface" />
  <meta name="author" content="Inverse inc." />
  <link href="/mail/SOGo.woa/WebServerResources/css/styles.css" rel="stylesheet" />
  </head><body>SOGo</body></html>
HTML

NO_AUTHOR = <<~HTML
  <!DOCTYPE html><html><head><title>SOGo</title>
  <meta name="description" content="SOGo Web Interface" />
  <link href="/SOGo.woa/WebServerResources/css/styles.css" rel="stylesheet" />
  </head><body>SOGo</body></html>
HTML

NO_RESOURCE = <<~HTML
  <!DOCTYPE html><html><head><title>SOGo</title>
  <meta name="description" content="SOGo Web Interface" />
  <meta name="author" content="Inverse inc." />
  </head><body>SOGo</body></html>
HTML

NO_DESCRIPTION = <<~HTML
  <!DOCTYPE html><html><head><title>SOGo</title>
  <meta name="author" content="Inverse inc." />
  <link href="/SOGo.woa/WebServerResources/css/styles.css" rel="stylesheet" />
  </head><body>SOGo</body></html>
HTML

TITLE_ONLY = <<~HTML
  <!DOCTYPE html><html><head><title>SOGo</title></head>
  <body><h1>SOGo reviews</h1><p>An article about SOGo groupware.</p></body></html>
HTML

PROSE = <<~HTML
  <!DOCTYPE html><html><head><title>Groupware comparison</title></head><body>
  <p>SOGo is a groupware server; its login page says "SOGo Web Interface"
  and credits "Inverse inc.". See https://www.sogo.nu for details.</p>
  </body></html>
HTML

ESCAPED_SAMPLE = <<~HTML
  <!DOCTYPE html><html><head><title>SOGo documentation</title></head>
  <body><pre>&lt;meta name="description" content="SOGo Web Interface"/&gt;
  &lt;meta name="author" content="Inverse inc."/&gt;
  &lt;link href="/SOGo.woa/WebServerResources/css/styles.css"/&gt;</pre></body></html>
HTML

OTHER_META = <<~HTML
  <!DOCTYPE html><html><head><title>Mail</title>
  <meta name="description" content="A webmail service" />
  <meta name="author" content="Acme" />
  <link href="/static/app.css" rel="stylesheet" />
  </head><body>Mail</body></html>
HTML

RESOURCE_ONLY = <<~HTML
  <!DOCTYPE html><html><head><title>Status</title></head>
  <body><a href="/SOGo.woa/WebServerResources/css/styles.css">asset</a></body></html>
HTML

plugins_directory = ARGV[0] or abort "usage: ruby plugin_sogo_check.rb <plugins directory>"
load File.join(plugins_directory, "sogo.rb")
plugin = Plugin.plugins.fetch(0)
abort "expected plugin name SOGo" unless plugin.name == "SOGo"
abort "expected website https://www.sogo.nu" unless plugin.website == "https://www.sogo.nu"

def page_matched?(plugin, page)
  plugin.matches.any? do |match|
    next false unless match[:search] == "body"
    next false if match[:url]
    next false unless match[:version].nil?

    hit = false
    hit ||= page.match?(match[:regexp]) if match[:regexp].is_a?(Regexp)
    hit ||= page.include?(match[:text]) if match[:text].is_a?(String)
    hit
  end
end

cases = {
  "real SOGo landing" => [REAL_SOGO, true, nil],
  "reversed description meta" => [REVERSED_DESCRIPTION, true, nil],
  "reversed author meta" => [REVERSED_AUTHOR, true, nil],
  "SOGo behind a deployment prefix" => [PREFIXED_MOUNT, true, nil],
  "missing author marker" => [NO_AUTHOR, false, nil],
  "missing resource reference" => [NO_RESOURCE, false, nil],
  "missing description marker" => [NO_DESCRIPTION, false, nil],
  "title-only article" => [TITLE_ONLY, false, nil],
  "prose describing the landing" => [PROSE, false, nil],
  "escaped code sample" => [ESCAPED_SAMPLE, false, nil],
  "other product metadata" => [OTHER_META, false, nil],
  "resource reference only" => [RESOURCE_ONLY, false, nil],
}

failures = cases.filter_map do |name, (body, expected, expected_version)|
  actual = page_matched?(plugin, body)
  problems = []
  problems << "expected product #{expected}, got #{actual}" if actual != expected
  "  #{name}: #{problems.join('; ')}" unless problems.empty?
end

if failures.empty?
  puts "plugin_sogo_check: all #{cases.length} cases passed"
else
  warn failures.join("\n")
  exit 1
end

if ENV.key?("WHATWEB_BINARY")
  require_relative "whatweb_runtime_check"
  check_whatweb_runtime("SOGo", "sogo.rb", cases, plugins_directory)
end
