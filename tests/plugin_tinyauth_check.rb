# Behavioral check for the Tinyauth plugin's application-shell markers.
#
# Usage: ruby plugin_tinyauth_check.rb <plugins directory>
# Exits 1 if a real Tinyauth landing does not match or a lookalike matches.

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

  def respond_to_missing?(_name, _include_private = false)
    ALLOWED.include?(_name)
  end
end

REAL_513 = <<~HTML
  <!doctype html>
  <html lang="en">
    <head>
      <meta charset="UTF-8" />
      <link rel="apple-touch-icon" sizes="180x180" href="/apple-touch-icon.png" />
      <meta name="apple-mobile-web-app-title" content="Tinyauth" />
      <link rel="manifest" href="/site.webmanifest" />
      <title>Tinyauth</title>
      <script type="module" crossorigin src="/assets/index-98qSeCAk.js"></script>
    </head>
    <body><div id="root"></div></body>
  </html>
HTML

REAL_520 = <<~HTML
  <!doctype html>
  <html lang="en">
    <head>
      <meta charset="UTF-8" />
      <meta name="viewport" content="width=device-width, initial-scale=1.0" />
      <link rel="icon" type="image/svg+xml" href="/favicon.svg" />
      <link rel="apple-touch-icon" sizes="180x180" href="/apple-touch-icon.png" />
      <meta name="apple-mobile-web-app-title" content="Tinyauth" />
      <meta name="robots" content="nofollow, noindex" />
      <meta name="description" content="The tiniest authentication and authorization server you have ever seen." />
      <link rel="manifest" href="/site.webmanifest" />
      <title>Tinyauth</title>
      <script type="module" crossorigin src="/assets/index-DXm4lSo5.js"></script>
    </head>
    <body><div id="root"></div></body>
  </html>
HTML

TITLE_ONLY = '<html><head><title>Tinyauth</title></head><body>docs</body></html>'
TITLE_MANIFEST = '<html><head><title>Tinyauth</title><link rel="manifest" href="/site.webmanifest" /></head><body>x</body></html>'
TITLE_APPLE = '<html><head><title>Tinyauth</title><meta name="apple-mobile-web-app-title" content="Tinyauth" /></head><body>x</body></html>'
OTHER_DASHBOARD = '<html><head><title>Some Dashboard</title><link rel="manifest" href="/site.webmanifest" /><meta name="apple-mobile-web-app-title" content="Other" /></head><body>x</body></html>'
GENERIC = '<html><head><title>Welcome</title></head><body>hello</body></html>'

plugins_directory = ARGV[0]
load File.join(plugins_directory, "tinyauth.rb")
plugin = Plugin.plugins.last

def match_for(plugin, page)
  plugin.matches.find do |match|
    next false if match[:url]

    hit = false
    hit ||= page.match?(match[:regexp]) if match[:regexp].is_a?(Regexp)
    hit ||= page.match?(match[:version]) if match[:version].is_a?(Regexp)
    hit ||= page.include?(match[:text]) if match[:text].is_a?(String)
    hit
  end
end

def page_matched?(plugin, page)
  !match_for(plugin, page).nil?
end

failures = []
failures << "5.1.3 landing did not match" unless page_matched?(plugin, REAL_513)
failures << "5.2.0 landing did not match" unless page_matched?(plugin, REAL_520)
failures << "title-only lookalike matched" if page_matched?(plugin, TITLE_ONLY)
failures << "title+manifest lookalike matched" if page_matched?(plugin, TITLE_MANIFEST)
failures << "title+apple lookalike matched" if page_matched?(plugin, TITLE_APPLE)
failures << "other dashboard matched" if page_matched?(plugin, OTHER_DASHBOARD)
failures << "generic page matched" if page_matched?(plugin, GENERIC)

begin
  Plugin.new.instance_eval { websit "https://example.test" }
  failures << "misspelled DSL attribute was accepted"
rescue NoMethodError
  # expected: the stand-in rejects an unknown DSL attribute
end

puts failures
exit(failures.empty? ? 0 : 1)
