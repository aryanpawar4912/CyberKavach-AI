# Generated manually to repair schema drift and add model_name choices
import django.utils.timezone
from django.db import migrations, models


def ensure_trained_at_not_null(apps, schema_editor):
    TrainedModel = apps.get_model('machine_learning', 'TrainedModel')
    with schema_editor.connection.cursor() as cursor:
        table_description = schema_editor.connection.introspection.get_table_description(
            cursor, 'machine_learning_trainedmodel'
        )
        cols = {r.name: r for r in table_description}

        # Step 1: If column is missing, add it as nullable initially to allow safe data population
        if 'trained_at' not in cols:
            temp_field = models.DateTimeField(
                null=True,
                blank=True,
                default=django.utils.timezone.now,
            )
            temp_field.set_attributes_from_name('trained_at')
            schema_editor.add_field(TrainedModel, temp_field)

        # Step 2: Populate any existing rows with valid timestamps
        cursor.execute(
            "UPDATE machine_learning_trainedmodel SET trained_at = COALESCE(evaluation_timestamp, datetime('now')) WHERE trained_at IS NULL;"
        )

        # Step 3: If column permits NULL, alter to NOT NULL using Django schema_editor
        cursor.execute("PRAGMA table_info('machine_learning_trainedmodel');")
        pragma_cols = {r[1]: {'notnull': r[3]} for r in cursor.fetchall()}
        if pragma_cols.get('trained_at') and pragma_cols['trained_at']['notnull'] == 0:
            old_field = models.DateTimeField(null=True, blank=True)
            old_field.set_attributes_from_name('trained_at')
            new_field = models.DateTimeField(auto_now_add=True)
            new_field.set_attributes_from_name('trained_at')
            schema_editor.alter_field(TrainedModel, old_field, new_field)


class Migration(migrations.Migration):

    dependencies = [
        ('machine_learning', '0002_trainedmodel_evaluation_timestamp_and_more'),
    ]

    operations = [
        migrations.RunPython(
            ensure_trained_at_not_null,
            reverse_code=migrations.RunPython.noop,
        ),
        migrations.AlterField(
            model_name='trainedmodel',
            name='model_name',
            field=models.CharField(
                choices=[
                    ('random_forest', 'Random Forest'),
                    ('decision_tree', 'Decision Tree'),
                    ('svm', 'Support Vector Machine'),
                    ('knn', 'K-Nearest Neighbors'),
                    ('logistic_regression', 'Logistic Regression'),
                    ('naive_bayes', 'Gaussian Naive Bayes'),
                ],
                max_length=50,
            ),
        ),
    ]
