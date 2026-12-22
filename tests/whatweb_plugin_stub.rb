# Minimal WhatWeb Plugin DSL stand-in shared by the behavioral check scripts.
#
# It evaluates a plugin file the way WhatWeb's loader does for the attributes
# the checks inspect, and rejects an unknown DSL attribute so a typo in a
# plugin fails at load time.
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

  # `passive do ... end` and `aggressive do ... end` take a block, which the
  # generic attribute setter above does not capture.
  def passive(&block)
    @passive = block unless block.nil?
    @passive
  end

  def aggressive(&block)
    @aggressive = block unless block.nil?
    @aggressive
  end

  def method_missing(name, *_args, &_block)
    raise NoMethodError, "unknown WhatWeb Plugin DSL attribute: #{name}"
  end

  def respond_to_missing?(name, _include_private = false)
    ALLOWED.include?(name)
  end
end
