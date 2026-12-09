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

# Wicket may render the form attributes in a different order.
real_landing_class_first = <<~HTML
  <html><head><title>GeoServer: Welcome</title>
  <link href="./wicket/resource/org.geoserver.web.GeoServerBasePage/favicon-ver-CD7C91844A87FE589C62DFE238A2ACA7.ico" rel="shortcut icon"/>
  </head><body>
  <form class="gs-login-form" method="post" action="http://127.0.0.1:8081/geoserver/j_spring_security_check">
  </form></body></html>
HTML

# Preserved upstream matches: the 2.x welcome favicon and redirect page.
legacy_welcome = <<~HTML
  <html><head>
  <link rel="shortcut icon" href="resources/org.geoserver.web.GeoServerBasePage/favicon.ico"/>
  </head><body></body></html>
HTML

legacy_redirect = <<~HTML
  <html><body>
  <p><b>Redirecting to the actual home page.</b></p>
  <p>If you're stuck here, it means you don't have javascript
  enabled. Javascript is required to actually use the GeoServer admin console.</p>
  </body>
</html>
HTML

title_only = "<html><head><title>GeoServer: Welcome</title></head><body>Welcome</body></html>"
other_product = '<html><head><title>Acme Login</title></head><body><form class="gs-login-form" method="post" action="/acme/j_spring_security_check"></form></body></html>'

abort "real GeoServer 3.x landing did not match" unless matches?(plugin, real_landing)
abort "class-first GeoServer 3.x landing did not match" unless matches?(plugin, real_landing_class_first)
abort "legacy GeoServer welcome page did not match" unless matches?(plugin, legacy_welcome)
abort "legacy GeoServer redirect page did not match" unless matches?(plugin, legacy_redirect)
abort "title-only lookalike matched" if matches?(plugin, title_only)
abort "other-product login matched" if matches?(plugin, other_product)

puts "GeoServer plugin check passed"
