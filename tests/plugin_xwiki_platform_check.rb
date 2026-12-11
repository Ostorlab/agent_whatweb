# Behavioral check for the XWiki Platform plugin's page markers and version.
#
# Usage: ruby plugin_xwiki_platform_check.rb <plugins directory>
# Exits 1 if the real vulnerable/fixed footers do not match and extract the
# release, or if a page that only mentions XWiki matches.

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
    raise NoMethodError, "unknown WhatWeb Plugin DSL attribute: #{name}"
  end

  def respond_to_missing?(name, _include_private = false)
    ALLOWED.include?(name)
  end
end

MODERN_VULNERABLE = <<~HTML
  <!doctype html>
  <html data-xwiki-wiki="xwiki" data-xwiki-space="Main" data-xwiki-page="WebHome">
  <body><footer id="footerglobal">
    <div id="xwikilicence"></div>
    <div id="xwikiplatformversion">
      <a href="https://extensions.xwiki.org?id=org.xwiki.platform:xwiki-platform-distribution-jetty-hsqldb:17.10.9">
        XWiki Jetty HSQLDB 17.10.9
      </a>
    </div>
  </footer></body></html>
HTML

MODERN_FIXED = MODERN_VULNERABLE.gsub("17.10.9", "17.10.10")

LEGACY = <<~HTML
  <!doctype html>
  <html><body>
    <div id="xwikilicence"></div>
    <div id="xwikiplatformversion">Powered by XWiki Enterprise 14.10.21</div>
  </body></html>
HTML

DATA_ONLY = '<!doctype html><html data-xwiki-wiki="xwiki"><body>Home</body></html>'
SUBWIKI = '<!doctype html><html data-xwiki-wiki="engineering"><body>Home</body></html>'
LOOKALIKE = '<!doctype html><html><head><title>XWiki docs mirror</title></head><body>XWiki is a wiki platform. This is not an XWiki instance.</body></html>'
GENERIC = '<!doctype html><html><body><div id="xwikilicence"></div><div id="xwikiplatformversion">Other App 1.0.0</div></body></html>'

plugins_directory = ARGV[0] or abort "usage: ruby plugin_xwiki_platform_check.rb <plugins directory>"
load File.join(plugins_directory, "xwiki_platform.rb")

plugin = Plugin.plugins.fetch(0)
text_matches = plugin.matches.select { |match| match[:search] == "body" }
version_matches = plugin.matches.select { |match| match[:version] }

text_regexps = text_matches.map { |match| Regexp.new(match[:regexp]) }

def version_for(matches, body)
  matches.filter_map do |match|
    regexp = match[:version]
    offset = match[:offset] || 0
    captures = body.scan(regexp).first
    captures && captures[offset]
  end.first
end

failures = []
failures << "modern vulnerable page did not match" if text_regexps.none? { |r| MODERN_VULNERABLE.match?(r) }
failures << "modern fixed page did not match" if text_regexps.none? { |r| MODERN_FIXED.match?(r) }
failures << "data-attribute-only page did not match" if text_regexps.none? { |r| DATA_ONLY.match?(r) }
failures << "lookalike matched" if text_regexps.any? { |r| LOOKALIKE.match?(r) }

data_marker = text_matches.find { |match| match[:name] == "XWiki Platform page data attributes" }
licence_marker = text_matches.find { |match| match[:name] == "XWiki Platform licence footer" }
if data_marker.nil?
  failures << "data-attribute marker is missing"
else
  data_regexp = Regexp.new(data_marker[:regexp])
  failures << "data-attribute marker did not match modern page" unless MODERN_VULNERABLE.match?(data_regexp)
  failures << "data-attribute marker did not match data-only page" unless DATA_ONLY.match?(data_regexp)
  failures << "data-attribute marker did not match sub-wiki page" unless SUBWIKI.match?(data_regexp)
end
if licence_marker.nil?
  failures << "licence-footer marker is missing"
else
  licence_regexp = Regexp.new(licence_marker[:regexp])
  failures << "licence-footer marker did not match modern page" unless MODERN_VULNERABLE.match?(licence_regexp)
  failures << "licence-footer marker did not match legacy page" unless LEGACY.match?(licence_regexp)
end

vulnerable_version = version_for(version_matches, MODERN_VULNERABLE)
fixed_version = version_for(version_matches, MODERN_FIXED)
legacy_version = version_for(version_matches, LEGACY)
failures << "vulnerable version: expected 17.10.9, got #{vulnerable_version.inspect}" unless vulnerable_version == "17.10.9"
failures << "fixed version: expected 17.10.10, got #{fixed_version.inspect}" unless fixed_version == "17.10.10"
failures << "legacy version: expected 14.10.21, got #{legacy_version.inspect}" unless legacy_version == "14.10.21"
failures << "generic footer extracted a version" if version_for(version_matches, GENERIC)

if failures.empty?
  puts "plugin_xwiki_platform_check: modern, legacy, data-only and lookalike cases passed"
else
  warn failures.join("\n")
  exit 1
end
