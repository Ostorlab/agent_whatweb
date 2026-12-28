# Behavioral check for the Papercut-SMTP plugin's product markers.
#
# Usage: ruby plugin_papercut_smtp_check.rb <plugins directory>
# Exits 1 if a genuine Papercut SMTP landing does not match or a lookalike
# matches.
require_relative "whatweb_plugin_stub"

GENUINE_810 = <<~HTML
  <!doctype html>
  <html lang="en">
  <head>
    <meta charset="utf-8">
    <title>Papercut SMTP</title>
    <base href="/">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <link rel="icon" type="image/x-icon" href="favicon.ico">
  <link rel="stylesheet" href="styles-W4TKN6SC.css"></head>
  <body>
    <app-root></app-root>
  <link rel="modulepreload" href="chunk-7YASPMMA.js"><script src="main-WZL2CKCG.js" type="module"></script></body>
  </html>
HTML

GENUINE_811 = <<~HTML
  <!doctype html>
  <html lang="en">
  <head>
    <meta charset="utf-8">
    <title lang="en">
      Papercut
      SMTP
    </title>
  <link rel="stylesheet" href="styles-8-1-1.css"></head>
  <body>
    <app-root></app-root>
  <script src="main-8-1-1.js" type="module"></script></body>
  </html>
HTML

CASED_TITLE = "<html><head><TITLE>Papercut SMTP</TITLE></head><body><app-root></app-root></body></html>"

GENUINE_MINIFIED = "<html><head><title>Papercut SMTP</title></head><body><app-root></app-root></body></html>"

APP_ROOT_BEFORE_TITLE = "<html><body><app-root></app-root><title>Papercut SMTP</title></body></html>"

FAR_APART = "<html><head><title>Papercut SMTP</title></head><body>" + ("x" * 20000) + "<app-root></app-root></body></html>"

OLD_7X = <<~HTML
  <!DOCTYPE html>
  <html ng-app="papercutApp">
    <head>
      <title>Papercut</title>
      <meta charset="utf-8">
    </head>
    <body>
      <div ui-view></div>
    </body>
  </html>
HTML

TITLE_ONLY = "<html><head><title>Papercut SMTP</title></head><body>Documentation.</body></html>"

APP_ROOT_ONLY = "<html><body><app-root></app-root></body></html>"

PROSE_MENTION = "<html><body>Papercut SMTP is mentioned in this mail-server comparison.</body></html>"

OTHER_PRODUCT = "<html><head><title>Papercut</title></head><body><app-root></app-root></body></html>"

plugins_directory = ARGV[0] or abort "usage: ruby plugin_papercut_smtp_check.rb <plugins directory>"
load File.join(plugins_directory, "papercut_smtp.rb")

plugin = Plugin.plugins.fetch(0)
abort "expected plugin name Papercut-SMTP" unless plugin.name == "Papercut-SMTP"
abort "expected one match entry" unless plugin.matches.length == 1
landing_entry = plugin.matches.fetch(0)
abort "landing entry must use a body :regexp" unless landing_entry[:search] == "body" && landing_entry[:regexp].is_a?(Regexp)

def page_matched?(plugin, page)
  plugin.matches.any? do |match|
    match[:search] == "body" && match[:url].nil? && page.match?(match[:regexp])
  end
end

cases = {
  "genuine 8.1.0 landing" => [GENUINE_810, true],
  "8.1.1 landing with title attributes and whitespace" => [GENUINE_811, true],
  "case-insensitive title" => [CASED_TITLE, true],
  "minified 8.x landing" => [GENUINE_MINIFIED, true],
  "app-root before title" => [APP_ROOT_BEFORE_TITLE, true],
  "markers more than 16384 characters apart" => [FAR_APART, false],
  "old 7.x Papercut landing" => [OLD_7X, false],
  "title only" => [TITLE_ONLY, false],
  "app-root only" => [APP_ROOT_ONLY, false],
  "prose mention" => [PROSE_MENTION, false],
  "other product with app-root" => [OTHER_PRODUCT, false],
}

failures = cases.filter_map do |name, (body, expected)|
  actual = page_matched?(plugin, body)
  next if actual == expected

  "#{name}: expected match=#{expected}, got match=#{actual}"
end

if failures.empty?
  puts "plugin_papercut_smtp_check: all #{cases.length} cases passed"
else
  warn failures.join("\n")
  exit 1
end
