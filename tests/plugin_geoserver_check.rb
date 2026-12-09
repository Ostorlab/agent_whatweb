# Behavioral check for the GeoServer 3.x login landing.
#
# Usage: ruby plugin_geoserver_check.rb <plugins directory>
# Exits 1 if a real 3.x landing does not match or a title-only lookalike does.

class Plugin
  @plugins = []

  class << self
    attr_reader :plugins

    def define(&block)
      plugin = new
      plugin.instance_eval(&block)
      @plugins << plugin
    end
  end

  def name(value = nil)
    @name = value unless value.nil?
    @name
  end

  def matches(value = nil)
    @matches = value unless value.nil?
    @matches || []
  end

  def method_missing(*_args, &_block)
    nil
  end

  def respond_to_missing?(*_args)
    true
  end
end

def matches?(plugin, body)
  plugin.matches.any? do |match|
    if match[:text]
      body.include?(match[:text])
    elsif match[:regexp]
      match[:regexp].match?(body)
    else
      false
    end
  end
end

plugins_directory = ARGV[0]
load File.join(plugins_directory, "geoserver.rb")
plugin = Plugin.plugins.fetch(0)

real_landing = <<~HTML
  <html><head><title>GeoServer: Welcome</title>
  <link href="./wicket/resource/org.geoserver.web.GeoServerBasePage/favicon-ver-CD7C91844A87FE589C62DFE238A2ACA7.ico" rel="shortcut icon"/>
  </head><body>
  <form method="post" action="http://127.0.0.1:8081/geoserver/j_spring_security_check" class="gs-login-form">
  </form></body></html>
HTML

title_only = "<html><head><title>GeoServer: Welcome</title></head><body>Welcome</body></html>"
other_product = '<html><head><title>Acme Login</title></head><body><form method="post" action="/acme/j_spring_security_check" class="gs-login-form"></form></body></html>'

abort "real GeoServer 3.x landing did not match" unless matches?(plugin, real_landing)
abort "title-only lookalike matched" if matches?(plugin, title_only)
abort "other-product login matched" if matches?(plugin, other_product)

puts "GeoServer plugin check passed"
