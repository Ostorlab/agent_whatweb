# Behavioral check for the GuppY plugin's product and release markers.
#
# Usage: ruby plugin_guppy_check.rb <plugins directory>
# Exits 1 if a genuine GuppY landing does not match, a lookalike matches, or
# the release comment does not yield the installed version.

class Plugin
  @plugins = []
  ALLOWED = %i[name authors version description website dorks matches passive aggressive].freeze

  class << self
    attr_reader :plugins

    def define(&block)
      plugin = new
      plugin.instance_eval(&block)
      @plugins << plugin
    end
  end

  ALLOWED.each do |attribute|
    define_method(attribute) do |value = nil|
      instance_variable_set("@#{attribute}", value) unless value.nil?
      instance_variable_get("@#{attribute}")
    end
  end

  def matches(value = nil)
    @matches = value unless value.nil?
    @matches || []
  end

  def method_missing(name, *_args, &_block)
    raise NoMethodError, "unknown WhatWeb Plugin DSL attribute: #{name}" unless ALLOWED.include?(name)

    nil
  end

  def respond_to_missing?(name, _include_private = false)
    ALLOWED.include?(name)
  end
end

LANDING_60022 = <<~HTML
  <!DOCTYPE html><html lang="fr"><head><title>GuppY 6.00</title>
  <meta name="generator" content="GuppY CMS" />
  </head><body>
  <!--[  GuppY v6.00.22 CeCILL Copyright (C) 2005-2026 by Laurent Duveau - https://www.freeguppy.org/  ]-->
  <p>Generated page.</p></body></html>
HTML

LANDING_60010 = <<~HTML
  <!DOCTYPE html><html lang="fr"><head><title>GuppY 6.00</title>
  <meta name="generator" content="GuppY CMS" />
  </head><body>
  <!--[  GuppY v6.00.10 CeCILL Copyright (C) 2005-2022 by Laurent Duveau - https://www.freeguppy.org/  ]-->
  </body></html>
HTML

GENERATOR_ONLY = <<~HTML
  <!DOCTYPE html><html><head><title>Site</title>
  <meta name="generator" content="GuppY CMS" />
  </head><body>Generated page.</body></html>
HTML

WORDPRESS = <<~HTML
  <!DOCTYPE html><html><head><title>Association site</title>
  <meta name="generator" content="WordPress 6.7" />
  </head><body>We migrated away from GuppY CMS last year.</body></html>
HTML

TEXT_ONLY = <<~HTML
  <!DOCTYPE html><html><head><title>GuppY fan page</title></head>
  <body>GuppY is a flat-file CMS. <a href="https://www.freeguppy.org/">GuppY</a></body></html>
HTML

TITLE_ONLY = <<~HTML
  <!DOCTYPE html><html><head><title>GuppY 6.00</title></head>
  <body>No generator tag and no release comment.</body></html>
HTML

plugins_directory = ARGV[0] or abort "usage: ruby plugin_guppy_check.rb <plugins directory>"
load File.join(plugins_directory, "guppy.rb")

plugin = Plugin.plugins.fetch(0)
version_matches = plugin.matches.select { |match| match[:search] == "body" && match[:version] }
generator_matches = plugin.matches.select { |match| match[:search] == "body" && match[:regexp] }
abort "expected a GuppY release-version matcher" if version_matches.length != 1
abort "expected a GuppY generator-meta matcher" if generator_matches.length != 1

version_regexp = Regexp.new(version_matches.first[:version])
generator_regexp = Regexp.new(generator_matches.first[:regexp])

cases = {
  "GuppY 6.00.22 landing" => [LANDING_60022, true, "6.00.22"],
  "GuppY 6.00.10 landing" => [LANDING_60010, true, "6.00.10"],
  "GuppY generator meta only" => [GENERATOR_ONLY, true, nil],
  "WordPress lookalike that mentions GuppY" => [WORDPRESS, false, nil],
  "GuppY text-only page" => [TEXT_ONLY, false, nil],
  "GuppY title-only page" => [TITLE_ONLY, false, nil],
}

failures = cases.filter_map do |name, (body, expected_version, expected_capture)|
  version = body[version_regexp, 1]
  product = !version.nil? || body.match?(generator_regexp)
  if product != expected_version
    "#{name}: expected product=#{expected_version}, got #{product}"
  elsif expected_capture && version != expected_capture
    "#{name}: expected version #{expected_capture}, got #{version.inspect}"
  end
end

if failures.empty?
  puts "plugin_guppy_check: all #{cases.length} cases passed"
else
  warn failures.join("\n")
  exit 1
end
