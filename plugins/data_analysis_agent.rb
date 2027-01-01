##
# Data-Analysis-Agent fingerprint for the asset inventory and
# vulnerable-component matching.
#
# The public landing page (and the cloud login page) serves the application
# template with:
#
#   <span class="sb-brand-tagline" data-i18n="app.subtitle">Intelligent Analysis Agent</span>
#   data-i18n="app.title"
#   data-action="addMcpServer"
#   /static/js/theme_bootstrap.js?v=v1.7.1
#
# The release is carried in the asset query (`?v=v<release>`), which is the
# version the Python service reports as CURRENT_VERSION. Requiring the tagline
# element, the app.title marker, the MCP action and the bootstrap asset keeps a
# page that merely mentions the product or repeats one marker from matching.
##
data_analysis_agent = /\A(?=.*class\s*=\s*["']sb-brand-tagline["'][^>]*>\s*Intelligent\s+Analysis\s+Agent)(?=.*data-i18n\s*=\s*["']app\.title["'])(?=.*data-action\s*=\s*["']addMcpServer["'])(?=.*\/static\/js\/theme_bootstrap\.js)/mi
data_analysis_agent_versioned = /\A(?=.*class\s*=\s*["']sb-brand-tagline["'][^>]*>\s*Intelligent\s+Analysis\s+Agent)(?=.*data-i18n\s*=\s*["']app\.title["'])(?=.*data-action\s*=\s*["']addMcpServer["'])(?=.*\/static\/js\/theme_bootstrap\.js\?v=v([0-9]+\.[0-9]+(?:\.[0-9A-Za-z-]+)?))/mi

Plugin.define do
  name "Data-Analysis-Agent"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies Data-Analysis-Agent (Business Analyst Agent) from its public landing template markers: the sb-brand-tagline element with Intelligent Analysis Agent, data-i18n=app.title, the addMcpServer action and the theme_bootstrap.js asset. The release is extracted from the asset query (?v=v<release>)."
  website "https://github.com/Zafer-Liu/Data-Analysis-Agent"

  matches [
    {
      :name => "Data-Analysis-Agent landing template",
      :search => "body",
      :regexp => data_analysis_agent,
    },
    {
      :name => "Data-Analysis-Agent landing asset version",
      :search => "body",
      :regexp => data_analysis_agent_versioned,
      :version => data_analysis_agent_versioned,
    },
  ]
end
