# Behavioral check for the TimeTracker plugin's login-page match.
#
# Usage: ruby plugin_timetracker_check.rb <plugins directory>
# Exits 1 if a genuine TimeTracker login page does not match, or a lookalike
# matches. When WHATWEB_BINARY is set, the body fixtures are also run through
# the real WhatWeb runtime.

require_relative "whatweb_plugin_stub"

plugins_directory = ARGV[0] or abort "usage: ruby plugin_timetracker_check.rb <plugins directory>"
load File.join(plugins_directory, "timetracker.rb")
plugin = Plugin.plugins.last
match = plugin.matches.find { |candidate| candidate[:search] == "body" }

failures = []
failures << "plugin name is not TimeTracker" unless plugin.name == "TimeTracker"
failures << "plugin website is wrong" unless plugin.website == "https://github.com/DRYTRIX/TimeTracker"
failures << "plugin has no Ostorlab author" unless Array(plugin.authors).include?("Ostorlab")
failures << "no body match" if match.nil?
regexp = match && match[:regexp]
failures << "no regexp" if regexp.nil?

real_login = <<~HTML
  <!DOCTYPE html>
  <html lang="en">
  <head>
    <meta charset="utf-8">
    <title>Login - Time Tracker</title>
  </head>
  <body>
    <div class="text-center">
      <img src="/static/images/timetracker-logo-light.svg" alt="TimeTracker Logo" class="w-32 h-32 dark:hidden">
      <img src="/static/images/timetracker-logo-dark.svg" alt="TimeTracker Logo" class="w-32 h-32 hidden dark:block">
      <h1 class="text-4xl font-bold">TimeTracker</h1>
      <p>Track time. Stay organized.</p>
    </div>
  </body>
  </html>
HTML

minified_login =
  '<!doctype html><html><body><img src="/static/images/timetracker-logo-light.svg"><h1>TimeTracker</h1></body></html>'
heading_before_logo =
  '<html><body><h1>TimeTracker</h1><img src="/static/images/timetracker-logo-dark.svg"></body></html>'
alt_marker_only =
  '<html><body><img src="/static/images/timetracker-logo-light.svg" alt="TimeTracker Logo"></body></html>'
alt_before_logo =
  '<html><body><img alt="TimeTracker Logo" src="/static/images/timetracker-logo-light.svg"></body></html>'
cross_line_login = <<~HTML
  <html><body>
    <img src="/static/images/timetracker-logo-light.svg">
    <h1>TimeTracker</h1>
  </body></html>
HTML
case_insensitive_login =
  '<html><body><img src="/static/images/timetracker-logo-light.svg"><h1>TIMETRACKER</h1></body></html>'
heading_only =
  '<html><head><title>Time Tracker</title></head><body><h1>TimeTracker</h1></body></html>'
logo_only =
  '<html><head><title>Time Tracker</title></head><body><img src="/static/images/timetracker-logo-light.svg"></body></html>'
other_product =
  '<html><body><h1>Acme Time Tracking</h1><img src="/static/images/logo-acme.svg"></body></html>'
prose =
  '<html><body><p>The TimeTracker logo is /static/images/timetracker-logo-light.svg.</p></body></html>'

cases = {
  "real login page" => [true, real_login],
  "minified login" => [true, minified_login],
  "heading before logo" => [true, heading_before_logo],
  "alt text marker only" => [true, alt_marker_only],
  "alt text before logo" => [true, alt_before_logo],
  "cross-line heading after logo" => [true, cross_line_login],
  "case-insensitive heading" => [true, case_insensitive_login],
  "heading without the logo" => [false, heading_only],
  "logo without the heading or alt" => [false, logo_only],
  "other time-tracking product" => [false, other_product],
  "product name in prose" => [false, prose],
}

if regexp
  cases.each do |name, (expected, body)|
    actual = body.match?(regexp)
    failures << "#{name}: expected #{expected}, got #{actual}" if actual != expected
  end
end

abort failures.join("\n") unless failures.empty?
puts "timetracker: all #{cases.length} login cases passed"

if ENV.key?("WHATWEB_BINARY")
  require_relative "whatweb_runtime_check"
  runtime_cases = cases.to_h do |name, (expected, body)|
    [name, [body, expected, nil, 200]]
  end
  check_whatweb_runtime("TimeTracker", "timetracker.rb", runtime_cases, plugins_directory)
end
