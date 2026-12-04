# Behavioral check for the sabre/dav plugin's product markers.
#
# Usage: ruby plugin_sabredav_check.rb <plugins directory>
# Exits 1 if a genuine sabre/dav response does not match or a lookalike does.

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

plugins_directory = ARGV[0]
load File.join(plugins_directory, "sabredav.rb")
plugin = Plugin.plugins.last

header_match = plugin.matches.find { |match| match[:search] == "headers[x-sabre-version]" }
body_match = plugin.matches.find { |match| match[:search] == "body" }
auth_match = plugin.matches.find { |match| match[:search] == "headers[www-authenticate]" }

failures = []
if header_match.nil? || !"4.7.1".match?(header_match[:regexp])
  failures << "real X-Sabre-Version header did not match"
elsif header_match[:version].match("4.7.1")[1] != "4.7.1"
  failures << "header version was not extracted"
end

landing = "<html><head><title>/ - sabre/dav 4.7.1</title></head><body>DAV</body></html>"
if body_match.nil? || !landing.match?(body_match[:regexp])
  failures << "browser landing title did not match"
elsif body_match[:version].match(landing)[1] != "4.7.1"
  failures << "title version was not extracted"
end

lookalikes = [
  "",
  "<html><head><title>WebDAV</title></head><body>sabre/dav is mentioned here</body></html>",
  "<html><head><title>Example</title></head><body>hello</body></html>",
]
if auth_match.nil? || !'Basic realm="sabre/dav"'.match?(auth_match[:regexp])
  failures << "sabre/dav authentication realm did not match"
end
if auth_match && auth_match[:regexp].match?('Basic realm="Example"')
  failures << "unrelated authentication realm matched"
end
if header_match && header_match[:regexp].match?("Apache/2.4")
  failures << "unrelated Server header matched"
end
lookalikes.each do |page|
  failures << "lookalike body matched: #{page}" if body_match && body_match[:regexp].match?(page)
end

if failures.empty?
  puts "sabre/dav plugin markers OK"
else
  warn failures.join("\n")
  exit 1
end
