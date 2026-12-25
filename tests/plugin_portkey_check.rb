# Behavioral check for the Portkey AI Gateway plugin's product markers.
#
# Usage: ruby plugin_portkey_check.rb <plugins directory>
# Exits 1 if a genuine response does not match or a lookalike does.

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
load File.join(plugins_directory, "portkey.rb")
plugin = Plugin.plugins.last

failures = []
failures << "plugin must define exactly two matches" unless plugin.matches.length == 2

root_match = plugin.matches[0]
title_match = plugin.matches[1]
failures << "root match must search the body" unless root_match && root_match[:search] == "body"
failures << "title match must search the body" unless title_match && title_match[:search] == "body"

[
  "AI Gateway says hey!",
  " AI Gateway says hey! \n",
].each do |body|
  failures << "real root body did not match: #{body.inspect}" unless root_match && root_match[:regexp].match?(body)
end

[
  "<title>Portkey AI Gateway</title>",
  "<title lang=\"en\">Portkey AI Gateway</title>",
  "<title>PORTKEY AI GATEWAY</title>",
].each do |page|
  failures << "real UI title did not match: #{page.inspect}" unless title_match && title_match[:regexp].match?(page)
end

root_lookalikes = [
  "AI Gateway",
  "AI Gateway says hi!",
  "AI Gateway says hey! welcome",
  "<html><body>AI Gateway says hey!</body></html>",
  "Portkey AI Gateway",
]
root_lookalikes.each do |body|
  failures << "root lookalike matched: #{body.inspect}" if root_match && root_match[:regexp].match?(body)
end

title_lookalikes = [
  "<html><head><title>Portkey</title></head></html>",
  "<html><head><title>AI Gateway</title></head></html>",
  "<html><body>Portkey AI Gateway is mentioned here</body></html>",
]
title_lookalikes.each do |page|
  failures << "title lookalike matched: #{page.inspect}" if title_match && title_match[:regexp].match?(page)
end

failures << "plugin name is not the canonical product name" if plugin.name != "Portkey AI Gateway"

if failures.empty?
  puts "Portkey AI Gateway plugin markers OK"
else
  warn failures.join("\n")
  exit 1
end
