// Who runs this PhishGuard server. Shown in the footer and legal pages.
// The defaults are the original operator's details. If you run your own copy, change them here (the Docker build
// doesn't pass these variables through); with a plain `npm run build` you can also set NEXT_PUBLIC_OPERATOR_*.
export const OPERATOR = {
  name: process.env.NEXT_PUBLIC_OPERATOR_NAME || "JENA Tech and Sport Consulting LLC",
  shortName: process.env.NEXT_PUBLIC_OPERATOR_SHORT_NAME || "JENA",
  location: process.env.NEXT_PUBLIC_OPERATOR_LOCATION || "Katy, Texas",
  postal: process.env.NEXT_PUBLIC_OPERATOR_POSTAL || "Katy, Texas 77494",
  email: process.env.NEXT_PUBLIC_OPERATOR_EMAIL || "info@jenatechs.com",
  phone: process.env.NEXT_PUBLIC_OPERATOR_PHONE || "571-502-7567",
  entity: process.env.NEXT_PUBLIC_OPERATOR_ENTITY || "a Texas limited liability company",
  governingLaw: process.env.NEXT_PUBLIC_OPERATOR_LAW || "the State of Texas",
  venue: process.env.NEXT_PUBLIC_OPERATOR_VENUE || "Fort Bend County, Texas",
};
