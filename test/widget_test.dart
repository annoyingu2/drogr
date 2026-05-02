// Basic DRØGR widget smoke test — verifies the app launches and shows
// the onboarding screen on first run (default state).

import 'package:flutter_test/flutter_test.dart';

import 'package:drogr/main.dart';

void main() {
  testWidgets('DRØGR launches and shows the onboarding screen',
      (WidgetTester tester) async {
    await tester.pumpWidget(const DrogrApp());

    // The title should be visible.
    expect(find.text('DR\u00d8GR'), findsOneWidget);

    // First onboarding page heading should be visible.
    expect(find.text('GHOST PROTOCOL'), findsOneWidget);

    // NEXT button should be visible on first page.
    expect(find.text('NEXT'), findsOneWidget);
  });
}
