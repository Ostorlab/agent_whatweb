# Behavioral check for the Calibre-Web plugin's landing and login markers.
#
# Usage: ruby plugin_calibreweb_check.rb <plugins directory>
# Exits 1 if a real Calibre-Web page does not match or a lookalike matches.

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
  <!DOCTYPE html><html lang="en"><head>
    <meta charset="utf-8">
    <title>Calibre-Web | Books</title>
  </head><body>
    <a class="navbar-brand" href="/">Calibre-Web</a>
    <div class="modal fade" id="bookDetailsModal"></div>
  </body></html>
HTML

LOGIN_PAGE = <<~HTML
  <!DOCTYPE html><html lang="en"><head>
    <meta charset="utf-8">
    <title>Calibre-Web | Login</title>
  </head><body>
    <a class="navbar-brand" href="/">Calibre-Web</a>
    <form action="/login" method="post">
      <input id="username" name="username"><input id="password" name="password">
    </form>
  </body></html>
HTML

CUSTOM_TITLE = <<~HTML
  <!DOCTYPE html><html><head><title>My Library | Books</title></head><body>
    <a class="navbar-brand" href="/">Calibre-Web</a>
  </body></html>
HTML

CALIBRE_SERVER = <<~HTML
  <!DOCTYPE html><html><head><title>Calibre Library</title></head><body>
    <h1>Calibre Library</h1><p>Books by author</p>
  </body></html>
HTML

DOCS_MENTION = <<~HTML
  <!DOCTYPE html><html><head><title>Documentation</title></head><body>
    <p>Calibre-Web is a web app for browsing, reading and downloading e-books.</p>
  </body></html>
HTML

GENERIC = '<html><head><title>Welcome</title></head><body>hello</body></html>'

plugins_directory = ARGV[0]
load File.join(plugins_directory, "calibreweb.rb")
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
failures << "login page did not match" unless page_matched?(plugin, LOGIN_PAGE)
failures << "navbar-only custom title did not match" unless page_matched?(plugin, CUSTOM_TITLE)
failures << "Calibre content server matched" if page_matched?(plugin, CALIBRE_SERVER)
failures << "docs page mentioning Calibre-Web matched" if page_matched?(plugin, DOCS_MENTION)
failures << "generic page matched" if page_matched?(plugin, GENERIC)

begin
  Plugin.new.instance_eval { websit "https://example.test" }
  failures << "misspelled DSL attribute was accepted"
rescue NoMethodError
  # expected: the stand-in rejects an unknown DSL attribute
end

puts failures
exit(failures.empty? ? 0 : 1)
