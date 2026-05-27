package com.borderprivacy.security;

import org.json.JSONArray;

final class BorderGuide {
    private final BorderCountry[] countries = new BorderCountry[]{
            new BorderCountry("US", "United States", "US", "HIGH",
                    "Border searches receive broader authority at ports of entry than ordinary domestic searches.",
                    "Contested for citizens; higher risk for non-citizens.",
                    "Possible; courts differ on biometric compulsion.",
                    "Yes, devices can be detained for review.",
                    new String[]{"Reboot to BFU before arrival", "Use passcode, not biometric unlock", "State non-consent clearly", "Record officer name and badge", "Contact counsel before unlocking"},
                    "Journalists should travel with minimal local source data and coordinate with counsel before crossing.",
                    "CBP border search authority and Directive 3340-049A"),
            new BorderCountry("UK", "United Kingdom", "UK", "HIGH",
                    "Schedule 7 powers can require device access at ports without ordinary suspicion.",
                    "Yes; refusal can be criminal under Schedule 7.",
                    "Yes.",
                    "Yes.",
                    new String[]{"Reboot before arrival", "Know refusal risks", "Request a seizure receipt", "Contact legal counsel"},
                    "Schedule 7 has been used against journalists; seek newsroom or NUJ support.",
                    "Terrorism Act 2000 Schedule 7"),
            new BorderCountry("EU", "European Union", "EU", "MEDIUM",
                    "Border powers vary by member state. GDPR data rights exist, but security powers differ.",
                    "Varies by country.",
                    "Varies by country.",
                    "Varies by country.",
                    new String[]{"Research the specific country", "Minimize data before travel", "Carry counsel contact info"},
                    "Press protections vary significantly between member states.",
                    "Member-state border laws and GDPR"),
            new BorderCountry("CA", "Canada", "CA", "MEDIUM",
                    "CBSA officers can examine devices at the border under customs authority.",
                    "Possible and legally contested.",
                    "Possible.",
                    "Yes.",
                    new String[]{"Use a clean travel profile", "Reboot before arrival", "Ask for receipt if seized"},
                    "Journalists should minimize source material and document device handling.",
                    "CBSA border search policy and Canadian customs law")
    };

    JSONArray all() throws Exception {
        JSONArray array = new JSONArray();
        for (BorderCountry country : countries) {
            array.put(country.toJson());
        }
        return array;
    }
}
