Plugin.define do
  name "Lucee"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Lucee is an open-source CFML application server and an alternative to Adobe ColdFusion."
  website "https://lucee.org/"

  matches [
    # Default welcome page heading.
    {
      :name => "Welcome page title",
      :text => "Rapid web development with Lucee!"
    },
    # Administrator component landing page.
    {
      :name => "Administrator title",
      :text => "Lucee Web Administrator"
    },
  ]

  passive do
    m = []

    # Default welcome page: "Lucee 5.4.3.16 on your system!"
    if @body =~ /Lucee\s+([0-9]+(?:\.[0-9]+){2,3})\s+on your system/i
      m << { :name => "Welcome page version", :version => "#{$1}" }
    # Missing-include error page: "Lucee 5.4.3.16 Error (missinginclude)"
    elsif @body =~ /Lucee\s+([0-9]+(?:\.[0-9]+){2,3})\s+Error\b/i
      m << { :name => "Error page version", :version => "#{$1}" }
    end

    m
  end
end
