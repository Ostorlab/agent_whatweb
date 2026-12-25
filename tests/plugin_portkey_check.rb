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

root_match = plugin.matches[0]
title_match = plugin.matches[1]

failures = []
[
  "AI Gateway says hey!",
  " AI Gateway says hey! \n",
].each do |body|
  failures << "real root body did not match: #{body.inspect}" unless root_match && root_match[:regexp].match?(body)
end

[
  "Portkey AI Gateway",
  "<html><head><title>Portkey AI Gateway</title></head></html>",
].each do |page|
  if page.include?("<title")
    failures << "real UI title did not match" unless title_match && title_match[:regexp].match?(page)
  end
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

if plugin.name != "Portkey AI Gateway"
  failures << "plugin name is not the canonical product name"
end

if failures.empty?
  puts "Portkey AI Gateway plugin markers OK"
else
  warn failures.join("\n")
  exit 1
end
