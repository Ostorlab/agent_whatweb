# Behavioral check for the m3u editor plugin's login-page markers.
#
# Usage: ruby plugin_m3u_editor_check.rb <plugins directory>
# Exits 1 if a genuine m3u editor login page does not match, or a lookalike does.
#
# When WHATWEB_BINARY is set, each fixture is also replayed through the
# installed WhatWeb runtime (see tests/whatweb_runtime_check.rb).

require_relative "whatweb_plugin_stub"

REAL_LOGIN = <<~HTML
  <!DOCTYPE html>
  <html lang="en" dir="ltr" class="fi">
  <head>
    <link rel="icon" href="/favicon.png" />
    <title>
      Login
       -
      m3u editor
    </title>
  </head>
  <body>
    <h1 class="fi-simple-header-heading">m3u editor</h1>
    <footer>
      <img src="/logo.svg" alt="m3u editor logo" width="20" height="20" />
      <a href="https://github.com/m3ue/m3u-editor" target="_blank">GitHub</a>
    </footer>
  </body>
  </html>
HTML

TITLE_ONLY = <<~HTML
  <html><head><title>Login - m3u editor</title></head>
  <body><h1>m3u editor</h1></body></html>
HTML

LOGO_ONLY = <<~HTML
  <html><head><title>Login</title></head>
  <body><img src="/logo.svg" alt="m3u editor logo" /></body></html>
HTML

LINK_ONLY = <<~HTML
  <html><head><title>Sign in</title></head>
  <body><a href="https://github.com/m3ue/m3u-editor">Source</a></body></html>
HTML

OTHER_PRODUCT = <<~HTML
  <html><head><title>Login - m3u proxy</title></head>
  <body><img alt="m3u proxy logo" /><a href="https://github.com/example/m3u-proxy">Source</a></body></html>
HTML

GENERIC_LOGIN = <<~HTML
  <html><head><title>Login</title></head><body><form>Sign in</form></body></html>
HTML

REORDERED_LOGIN = <<~HTML
  <html><head><title>Login - m3u editor</title></head>
  <body>
    <a href="https://github.com/m3ue/m3u-editor">GitHub</a>
    <img src="/logo.svg" alt="m3u editor logo" />
  </body></html>
HTML

plugins_directory = ARGV[0] or abort "usage: ruby plugin_m3u_editor_check.rb <plugins directory>"
load File.join(plugins_directory, "m3u_editor.rb")
plugin = Plugin.plugins.fetch(0)
abort "expected plugin name m3u editor" unless plugin.name == "m3u editor"
abort "expected website https://github.com/m3ue/m3u-editor" unless plugin.website == "https://github.com/m3ue/m3u-editor"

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

cases = {
  "real m3u editor login page" => [REAL_LOGIN, true, nil],
  "reordered project link before logo" => [REORDERED_LOGIN, true, nil],
  "title-only page" => [TITLE_ONLY, false, nil],
  "logo-only page" => [LOGO_ONLY, false, nil],
  "project-link-only page" => [LINK_ONLY, false, nil],
  "other m3u product" => [OTHER_PRODUCT, false, nil],
  "generic login page" => [GENERIC_LOGIN, false, nil],
}

failures = cases.filter_map do |name, (page, expected, _)|
  actual = page_matched?(plugin, page)
  "#{name}: expected match=#{expected}, got #{actual}" if actual != expected
end

if failures.empty?
  puts "plugin_m3u_editor_check: all #{cases.length} cases passed"
else
  warn failures.join("\n")
  exit 1
end

if ENV.key?("WHATWEB_BINARY")
  require_relative "whatweb_runtime_check"
  check_whatweb_runtime("m3u editor", "m3u_editor.rb", cases, plugins_directory)
end
