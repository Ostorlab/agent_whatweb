Plugin.define do
  name "Horilla"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies Horilla, an open-source HR and CRM application, from its login page."
  website "https://github.com/horilla/horilla-hr"

  matches [
    {
      :search => "body",
      :regexp => /(?=[\s\S]*id=["']passwordLoginForm["'])(?=[\s\S]*(?:oh-onboarding-card|alt=["']Horilla["']))/i,
      :name => "Horilla login page",
    },
  ]
end
