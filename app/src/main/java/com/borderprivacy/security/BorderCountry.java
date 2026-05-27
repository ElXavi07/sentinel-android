package com.borderprivacy.security;

import org.json.JSONArray;
import org.json.JSONObject;

final class BorderCountry {
    final String countryCode;
    final String countryName;
    final String flag;
    final String riskLevel;
    final String deviceSearchLaw;
    final String canDemandPasscode;
    final String canDemandBiometric;
    final String canSeizeDevice;
    final String[] recommendedActions;
    final String journalistNotes;
    final String legalBasis;

    BorderCountry(String countryCode, String countryName, String flag, String riskLevel,
                  String deviceSearchLaw, String canDemandPasscode, String canDemandBiometric,
                  String canSeizeDevice, String[] recommendedActions, String journalistNotes,
                  String legalBasis) {
        this.countryCode = countryCode;
        this.countryName = countryName;
        this.flag = flag;
        this.riskLevel = riskLevel;
        this.deviceSearchLaw = deviceSearchLaw;
        this.canDemandPasscode = canDemandPasscode;
        this.canDemandBiometric = canDemandBiometric;
        this.canSeizeDevice = canSeizeDevice;
        this.recommendedActions = recommendedActions;
        this.journalistNotes = journalistNotes;
        this.legalBasis = legalBasis;
    }

    JSONObject toJson() throws Exception {
        JSONArray actions = new JSONArray();
        for (String action : recommendedActions) {
            actions.put(action);
        }
        return new JSONObject()
                .put("countryCode", countryCode)
                .put("countryName", countryName)
                .put("flag", flag)
                .put("riskLevel", riskLevel)
                .put("deviceSearchLaw", deviceSearchLaw)
                .put("canDemandPasscode", canDemandPasscode)
                .put("canDemandBiometric", canDemandBiometric)
                .put("canSeizeDevice", canSeizeDevice)
                .put("recommendedActions", actions)
                .put("journalistNotes", journalistNotes)
                .put("legalBasis", legalBasis);
    }
}
