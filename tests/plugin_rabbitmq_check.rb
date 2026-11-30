# Behavioral check for the RabbitMQ management plugin's product-specific markers.
#
# Usage: ruby plugin_rabbitmq_check.rb <plugins directory>
# Exits 1 if a genuine RabbitMQ Management landing does not match or a
# lookalike does.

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

REAL_LANDING = <<~HTML
  <!DOCTYPE html>
  <html>
    <head>
      <meta http-equiv="X-UA-Compatible" content="IE=edge" />
      <title>RabbitMQ Management</title>
      <script src="js/ejs-runtime.js" type="text/javascript"></script>
      <script src="js/management-ejs.js" type="text/javascript"></script>
      <script src="js/oidc-oauth/bootstrap.js" type="module"></script>
    </head>
    <body><div id="outer"></div></body>
  </html>
HTML

TITLE_ONLY_LOOKALIKE = <<~HTML
  <!doctype html>
  <html><head><title>RabbitMQ Management</title></head>
  <body>RabbitMQ Management documentation and release notes.</body></html>
HTML

OTHER_PRODUCT = <<~HTML
  <!doctype html>
  <html><head><title>Some other console</title>
  <script src="js/management-ejs.js"></script></head><body></body></html>
HTML

plugins_directory = ARGV[0]
load File.join(plugins_directory, "rabbitmq.rb")
plugin = Plugin.plugins.last
body_patterns = plugin.matches
                       .select { |match| match[:search] == "body" }
                       .flat_map { |match| match.values.grep(Regexp) }

def body_matched?(patterns, page)
  patterns.any? { |pattern| page.match?(pattern) }
end

failures = []
failures << "real landing did not match" unless body_matched?(body_patterns, REAL_LANDING)
if body_matched?(body_patterns, TITLE_ONLY_LOOKALIKE)
  failures << "title-only lookalike matched"
end
if body_matched?(body_patterns, OTHER_PRODUCT)
  failures << "other product matched"
end

if failures.empty?
  puts "RabbitMQ plugin markers OK"
else
  warn failures.join("\n")
  exit 1
end
