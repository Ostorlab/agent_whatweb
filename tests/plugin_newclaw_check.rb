# Behavioral checks for NewClaw title encodings and lookalikes.
# Usage: ruby plugin_newclaw_check.rb <plugins directory>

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
  def matches(value = nil)
    @matches = value unless value.nil?
    @matches || []
  end
  def method_missing(*_args); end
end
load File.join(ARGV.fetch(0), 'newclaw.rb')
regex = Plugin.plugins.fetch(0).matches.fetch(0).fetch(:regexp)
cases = {
  'literal dash' => ['<title>NewClaw — Chat</title>', true],
  'named entity' => ['<title>NewClaw &mdash; Chat</title>', true],
  'decimal entity' => ['<title>NewClaw &#8212; Chat</title>', true],
  'hex entity' => ['<title>NewClaw &#x2014; Chat</title>', true],
  'uppercase hex entity' => ['<title>NewClaw &#X2014; Chat</title>', true],
  'multiline document' => ["<!doctype html>\n<title data-app=\"chat\">\n NewClaw —\n Chat \n</title>", true],
  'clone title' => ['<title>NewClaw clone — Chat</title>', false],
  'other dashboard' => ['<title>OtherDashboard — Chat</title>', false],
  'prose mention' => ['<title>Example</title><p>NewClaw — Chat</p>', false],
}
failures = cases.filter_map do |name, (body, expected)|
  actual = !body.scan(regex).empty?
  "#{name}: expected #{expected}, got #{actual}" if actual != expected
end
abort failures.join("\n") unless failures.empty?
puts "newclaw: #{cases.size} cases passed"
