# Behavioral check for the Leed plugin's product markers and version extraction.
#
# Usage: ruby plugin_leed_check.rb <plugins directory>
# Exits 1 if a genuine Leed landing does not match, a lookalike matches, or the
# version block is not extracted.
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

TITLE_ONLY = <<~HTML
  <html><head><title>Leed</title></head><body>Leed RSS reader documentation.</body></html>
HTML

DESCRIPTION_ONLY = <<~HTML
  <html><head><meta name="description" content="Agrégateur de flux RSS Leed"></head>
  <body>Other product.</body></html>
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
matches = plugin.matches

matches_any = lambda do |body|
  matches.any? do |match|
    pattern = match[:regexp] || match[:version]
    !body.scan(Regexp.new(pattern)).empty?
  end
end

extract_version = lambda do |body|
  matches.each do |match|
    next unless match[:version]

    found = Regexp.new(match[:version]).match(body)
    return found[1] if found && found[1]
  end
  nil
end

cases = {
  "genuine Leed landing" => [GENUINE, true, "1.16.0"],
  "reordered meta attributes" => [REORDERED, true, "1.16.1"],
  "title only" => [TITLE_ONLY, false, nil],
  "description only" => [DESCRIPTION_ONLY, false, nil],
  "logo and version only" => [LOGO_ONLY, false, nil],
  "prose mention" => [PROSE_MENTION, false, nil],
  "other product" => [OTHER_PRODUCT, false, nil],
}

failures = cases.filter_map do |name, (body, expected_match, expected_version)|
  actual_match = matches_any.call(body)
  actual_version = extract_version.call(body)
  next if actual_match == expected_match && actual_version == expected_version

  "#{name}: expected match=#{expected_match} version=#{expected_version.inspect}, " \
    "got match=#{actual_match} version=#{actual_version.inspect}"
end

if failures.empty?
  puts "plugin_leed_check: all #{cases.length} cases passed"
else
  warn failures.join("\n")
  exit 1
end
