// Runs an integration test with `flutter drive --keep-app-running`, which
// leaves the app installed afterwards (`flutter test` uninstalls it):
// tools/autofill_e2e.sh fills with the device the test set up.
import 'package:integration_test/integration_test_driver.dart';

Future<void> main() => integrationDriver();
