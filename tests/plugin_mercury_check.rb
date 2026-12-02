# Behavioral check for the Mercury plugin's landing and login markers.
#
# Usage: ruby plugin_mercury_check.rb <plugins directory>
# Exits 1 if a real Mercury page does not match or a lookalike matches.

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

PUBLIC_LANDING = <<~HTML
  <!doctype html><html lang="en"><head>
    <meta charset="utf-8" />
    <title>Mercury</title>
    <style>:root { --mercury-surface-color: #ffffff; --mercury-primary-color: #007bff; }</style>
  </head><body><div id="root"></div></body></html>
HTML

LOGIN_321 = <<~HTML
  <!DOCTYPE HTML><html><head>
    <meta charset="utf-8">
    <title>Mercury</title>
    <style>:root { --mercury-background-color: #f9fafb; --mercury-surface-color: #ffffff; }</style>
  </head><body><form action="/login" method="post">
    <input name="_xsrf" value="x"><input id="password_input" name="password" type="password">
  </form></body></html>
HTML

LOGIN_301 = <<~HTML
  <html><head>
    <title>Mercury </title>
    <link rel="stylesheet" href="/static/style/index.css">
  </head><body><form action="/login" method="post">
    <input name="_xsrf" value="x"><input id="password_input" name="password" type="password">
  </form></body></html>
HTML

JUPYTER_LOGIN = '<html><head><title>Jupyter Server</title></head><body><form action="/login" method="post"><input name="_xsrf"><input id="password_input" name="password"></form></body></html>'
MERCURY_TITLE_ONLY = '<html><head><title>Mercury</title></head><body>docs</body></html>'
THEME_ONLY = '<html><head><title>Dashboard</title><style>:root { --mercury-surface-color: #fff; }</style></head><body>x</body></html>'
GENERIC = '<html><head><title>Welcome</title></head><body>hello</body></html>'

plugins_directory = ARGV[0]
load File.join(plugins_directory, "mercury.rb")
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
failures << "public landing did not match" unless page_matched?(plugin, PUBLIC_LANDING)
failures << "3.2.1 login did not match" unless page_matched?(plugin, LOGIN_321)
failures << "3.0.1 login did not match" unless page_matched?(plugin, LOGIN_301)
failures << "stock Jupyter login matched" if page_matched?(plugin, JUPYTER_LOGIN)
failures << "title-only lookalike matched" if page_matched?(plugin, MERCURY_TITLE_ONLY)
failures << "theme-only lookalike matched" if page_matched?(plugin, THEME_ONLY)
failures << "generic page matched" if page_matched?(plugin, GENERIC)

begin
  Plugin.new.instance_eval { websit "https://example.test" }
  failures << "misspelled DSL attribute was accepted"
rescue NoMethodError
  # expected: the stand-in rejects an unknown DSL attribute
end

puts failures
exit(failures.empty? ? 0 : 1)
