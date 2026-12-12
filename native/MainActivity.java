package com.snihunter.app;

import android.os.Bundle;
import com.getcapacitor.BridgeActivity;

public class MainActivity extends BridgeActivity {
    @Override
    public void onCreate(Bundle savedInstanceState) {
        registerPlugin(CarrierTestPlugin.class);
        super.onCreate(savedInstanceState);
    }
}
