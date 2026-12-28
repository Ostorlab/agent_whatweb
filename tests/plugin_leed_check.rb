# Behavioral check for the Leed plugin's product markers and version extraction.
#
# Usage: ruby plugin_leed_check.rb <plugins directory>
# Exits 1 if a genuine Leed landing does not match, a lookalike matches, either
# match entry disagrees with its expectation, or the version block is not
# extracted.
require_relative "whatweb_plugin_stub"

GENUINE = <<~HTML
  <!doctype html><html class="no-js" lang="en"><head>
    <title>Leed</title>
    <meta charset="utf-8">
    <meta name="description" content="Agrégateur de flux RSS Leed">
    <meta name="author" content="IdleMan">
  </head><body>
    <h1 class="logo" id="title"><a href="./">L<i>eed</i></a><div class="versionBloc">1.16.0&nbsp;stable</div></h1>
  </body></html>
HTML

REORDERED = <<~HTML
  <!doctype html><html><head>
    <meta content="Agrégateur de flux RSS Leed" name="description">
    <meta content="IdleMan" name="author">
  </head><body>
    <h1 id="title" class="logo"><a href="./">L<i>eed</i></a><div class="versionBloc">1.16.1 stable</div></h1>
  </body></html>
HTML

DESCRIPTION_AND_LOGO_NO_VERSION = <<~HTML
  <html><head><meta name="description" content="Agrégateur de flux RSS Leed"></head>
  <body><h1 class="logo" id="title"><a href="./">L<i>eed</i></a></h1></body></html>
HTML

TITLE_ONLY = <<~HTML
  <html><head><title>Leed</title></head><body>Leed RSS reader documentation.</body></html>
HTML

DESCRIPTION_ONLY = <<~HTML
  <html><head><meta name="description" content="Agrégateur de flux RSS Leed"></head>
  <body>Other product.</body></html>
HTML

DESCRIPTION_AND_VERSION_NO_LOGO = <<~HTML
  <html><head><meta name="description" content="Agrégateur de flux RSS Leed"></head>
  <body><div class="versionBloc">1.16.0</div></body></html>
HTML

LOGO_ONLY = <<~HTML
  <html><body><h1 class="logo" id="title"><a href="./">L<i>eed</i></a><div class="versionBloc">1.16.0</div></h1></body></html>
HTML

PROSE_MENTION = <<~HTML
  <html><body>Agrégateur de flux RSS Leed is mentioned in this documentation about RSS readers.</body></html>
HTML

OTHER_PRODUCT = <<~HTML
  <html><head><meta name="description" content="Acme feed reader"></head>
  <body><h1 class="logo" id="title"><a href="./">Acme</a><div class="versionBloc">9.9.9</div></h1></body></html>
HTML

plugins_directory = ARGV[0] or abort "usage: ruby plugin_leed_check.rb <plugins directory>"
load File.join(plugins_directory, "leed.rb")

plugin = Plugin.plugins.fetch(0)
abort "expected plugin name Leed" unless plugin.name == "Leed"
matches = plugin.matches
abort "expected two match entries" unless matches.length == 2
landing_entry, version_entry = matches
abort "landing entry must use a body :regexp" unless landing_entry[:search] == "body" && landing_entry[:regexp].is_a?(Regexp)
abort "version entry must use a body :version" unless version_entry[:search] == "body" && version_entry[:version].is_a?(Regexp)

# Model WhatWeb's entry matching: a body entry matches on its :regexp, :text, or
# (when neither is present) its :version expression, and the first matching entry
# that captured a version supplies it.
def page_entry_match(match, page)
  return [false, nil] unless match[:search] == "body"
  return [false, nil] if match[:url]

  if match[:regexp].is_a?(Regexp)
    found = page.match(match[:regexp])
    return [true, nil] if found
  end
  if match[:text].is_a?(String)
    return [true, nil] if page.include?(match[:text])
  end
  if match[:version].is_a?(Regexp)
    found = page.match(match[:version])
    return [true, found[1]] if found
  end
  [false, nil]
end

def page_matched?(plugin, page)
  plugin.matches.any? { |match| page_entry_match(match, page)[0] }
end

def page_version(plugin, page)
  plugin.matches.each do |match|
    matched, version = page_entry_match(match, page)
    return version if matched && version
  end
  nil
end

# Fields: body, expected landing-entry match, expected version-entry match,
# expected extracted version.
cases = {
  "genuine Leed landing" => [GENUINE, true, true, "1.16.0"],
  "reordered meta attributes" => [REORDERED, true, true, "1.16.1"],
  "description and logo without a version block" => [DESCRIPTION_AND_LOGO_NO_VERSION, true, false, nil],
  "title only" => [TITLE_ONLY, false, false, nil],
  "description only" => [DESCRIPTION_ONLY, false, false, nil],
  "description and version block without the logo" => [DESCRIPTION_AND_VERSION_NO_LOGO, false, false, nil],
  "logo and version only" => [LOGO_ONLY, false, false, nil],
  "prose mention" => [PROSE_MENTION, false, false, nil],
  "other product" => [OTHER_PRODUCT, false, false, nil],
}

failures = cases.filter_map do |name, (body, expected_landing, expected_version_entry, expected_version)|
  landing_match = page_entry_match(landing_entry, body)[0]
  version_match, version = page_entry_match(version_entry, body)
  actual_match = page_matched?(plugin, body)
  actual_version = page_version(plugin, body)
  expected_match = expected_landing || expected_version_entry
  next if landing_match == expected_landing &&
          version_match == expected_version_entry &&
          actual_match == expected_match &&
          version == expected_version &&
          actual_version == expected_version

  "#{name}: expected landing=#{expected_landing} version-entry=#{expected_version_entry} " \
    "match=#{expected_match} version=#{expected_version.inspect}, got landing=#{landing_match} " \
    "version-entry=#{version_match} match=#{actual_match} version=#{version.inspect} " \
    "extracted=#{actual_version.inspect}"
end

if failures.empty?
  puts "plugin_leed_check: all #{cases.length} cases passed"
else
  warn failures.join("\n")
  exit 1
end
