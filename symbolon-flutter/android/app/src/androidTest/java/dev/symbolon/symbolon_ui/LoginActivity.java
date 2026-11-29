package dev.symbolon.symbolon_ui;

import android.app.Activity;
import android.os.Bundle;
import android.text.Editable;
import android.text.InputType;
import android.text.TextWatcher;
import android.view.View;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;

/**
 * A plain sign-in screen of another app: a username and a password field.
 * It runs in the test package's own process, so it shows what its fields
 * hold in a line the test reads ("login-state": user, a newline, password);
 * a password field's own text is not readable from outside. Java, not
 * Kotlin: the test APK leaves out the Kotlin runtime, which only the app's
 * process has.
 */
public class LoginActivity extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        final EditText user = new EditText(this);
        user.setContentDescription("login-user");
        user.setHint("Username");
        user.setInputType(InputType.TYPE_CLASS_TEXT);
        user.setAutofillHints(View.AUTOFILL_HINT_USERNAME);
        final EditText password = new EditText(this);
        password.setContentDescription("login-password");
        password.setHint("Password");
        password.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        password.setAutofillHints(View.AUTOFILL_HINT_PASSWORD);
        final TextView state = new TextView(this);
        state.setContentDescription("login-state");
        TextWatcher show = new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int start, int count, int after) {}
            @Override public void onTextChanged(CharSequence s, int start, int before, int count) {}
            @Override public void afterTextChanged(Editable s) { state.setText(user.getText() + "\n" + password.getText()); }
        };
        user.addTextChangedListener(show);
        password.addTextChangedListener(show);
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setPadding(48, 400, 48, 48);
        layout.addView(user);
        layout.addView(password);
        layout.addView(state);
        setContentView(layout);
    }
}
