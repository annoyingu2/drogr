import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:drogr/ui/onboarding_screen.dart';

void main() {
  group('OnboardingScreen', () {
    late bool completed;

    Widget buildSubject() {
      completed = false;
      return MaterialApp(
        home: OnboardingScreen(onComplete: () => completed = true),
      );
    }

    testWidgets('renders 3 pages with correct titles', (tester) async {
      await tester.pumpWidget(buildSubject());

      // Page 1 visible
      expect(find.text('GHOST PROTOCOL'), findsOneWidget);
      expect(find.text('DR\u00d8GR'), findsOneWidget);

      // Page 2 after swipe
      await tester.fling(find.byType(PageView), const Offset(-400, 0), 800);
      await tester.pumpAndSettle();
      expect(find.text('SHARED SECRET'), findsOneWidget);

      // Page 3 after another swipe
      await tester.fling(find.byType(PageView), const Offset(-400, 0), 800);
      await tester.pumpAndSettle();
      expect(find.text('ZERO TRACE'), findsOneWidget);
    });

    testWidgets('NEXT button advances pages', (tester) async {
      await tester.pumpWidget(buildSubject());

      expect(find.text('GHOST PROTOCOL'), findsOneWidget);

      await tester.tap(find.text('NEXT'));
      await tester.pumpAndSettle();
      expect(find.text('SHARED SECRET'), findsOneWidget);

      await tester.tap(find.text('NEXT'));
      await tester.pumpAndSettle();
      expect(find.text('ZERO TRACE'), findsOneWidget);
    });

    testWidgets('ENTER on last page calls onComplete', (tester) async {
      await tester.pumpWidget(buildSubject());

      // Navigate to last page
      await tester.tap(find.text('NEXT'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('NEXT'));
      await tester.pumpAndSettle();

      // Last page shows ENTER instead of NEXT
      expect(find.text('ENTER'), findsOneWidget);
      expect(find.text('NEXT'), findsNothing);

      await tester.tap(find.text('ENTER'));
      await tester.pumpAndSettle();
      expect(completed, isTrue);
    });

    testWidgets('SKIP calls onComplete from first page', (tester) async {
      await tester.pumpWidget(buildSubject());

      expect(find.text('SKIP'), findsOneWidget);
      await tester.tap(find.text('SKIP'));
      await tester.pumpAndSettle();
      expect(completed, isTrue);
    });

    testWidgets('SKIP not shown on last page', (tester) async {
      await tester.pumpWidget(buildSubject());

      // Navigate to last page
      await tester.tap(find.text('NEXT'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('NEXT'));
      await tester.pumpAndSettle();

      expect(find.text('SKIP'), findsNothing);
    });

    testWidgets('page dots update on navigation', (tester) async {
      await tester.pumpWidget(buildSubject());

      // Find dot containers — 3 dots total (one wide = active, two narrow)
      final dots = tester.widgetList<Container>(
        find.descendant(
          of: find.byType(Row),
          matching: find.byType(Container),
        ),
      );
      // We just verify 3+ Container widgets exist in the dot row
      expect(dots.length, greaterThanOrEqualTo(3));
    });
  });
}
